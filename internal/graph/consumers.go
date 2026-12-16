package graph

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
)

// ConsumerUses holds the symbols and packages referenced by external consumer
// checkouts configured via cfg.Consumers (--consumers).
type ConsumerUses struct {
	Entities    map[facts.Key]bool
	Packages    []string
	MatchedDirs int
}

// ScanConsumers parses, syntax only, the Go files of the modules under
// cfg.Consumers and returns the project entities they use and the project
// packages they import. A file that imports a project package uses its
// members written as pkg.Name (or bare Name for dot imports), and the methods
// and fields of that package — as well as types transitively exposed via those
// signatures or embedded structs — named in any selector or composite-literal
// key of the file.
func ScanConsumers(proj *facts.Project, cfg *config.Config, production bool) ConsumerUses {
	if proj == nil || cfg == nil || len(cfg.Consumers) == 0 {
		return ConsumerUses{}
	}
	mods := consumerProjectModules(proj.Module)
	own := map[string]bool{}
	for _, m := range mods {
		if m.Path != "" {
			own[m.Path] = true
		}
	}
	pkgNames := map[string]string{}
	for _, ff := range proj.Files {
		if ff != nil && !ff.InTest {
			pkgNames[ff.PkgPath] = ff.PkgName
		}
	}
	membersByPkg := map[string][]*facts.Entity{}
	membersByType := map[facts.Key][]*facts.Entity{}
	for _, e := range proj.Entities {
		if e != nil && (e.Kind == facts.KindMethod || e.Kind == facts.KindField) {
			membersByPkg[e.PkgPath] = append(membersByPkg[e.PkgPath], e)
			if e.Recv != "" {
				tk := facts.MakeKey(facts.KindType, e.PkgPath, "", e.Recv)
				membersByType[tk] = append(membersByType[tk], e)
			}
		}
	}
	used := map[facts.Key]bool{}
	imported := map[string]bool{}
	scan := func(path string) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return
		}
		local := map[string]string{}
		var dotImports []string
		filePkgs := map[string]bool{}
		for _, imp := range f.Imports {
			ipath, _ := strconv.Unquote(imp.Path.Value)
			if !matchesAnyModPath(ipath, mods) {
				continue
			}
			imported[ipath] = true
			name := pkgNames[ipath]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			switch name {
			case "", "_":
			case ".":
				dotImports = append(dotImports, ipath)
				filePkgs[ipath] = true
			default:
				local[name] = ipath
				filePkgs[ipath] = true
			}
		}
		if len(local) == 0 && len(dotImports) == 0 {
			return
		}
		if f, err = parser.ParseFile(fset, path, nil, parser.SkipObjectResolution); err != nil {
			return
		}
		names := map[string]bool{}
		var directKeys []facts.Key
		recordPkgSymbol := func(ipath, sym string) {
			for _, kind := range []facts.Kind{facts.KindFunc, facts.KindType, facts.KindInterface, facts.KindConst, facts.KindVar} {
				k := facts.MakeKey(kind, ipath, "", sym)
				if proj.Entities[k] != nil {
					used[k] = true
					directKeys = append(directKeys, k)
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				names[x.Sel.Name] = true
				if id, ok := x.X.(*ast.Ident); ok && local[id.Name] != "" {
					recordPkgSymbol(local[id.Name], x.Sel.Name)
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok {
					names[id.Name] = true
				}
			case *ast.Ident:
				if len(dotImports) > 0 && ast.IsExported(x.Name) {
					for _, ipath := range dotImports {
						recordPkgSymbol(ipath, x.Name)
					}
				}
			}
			return true
		})
		for ipath := range filePkgs {
			for _, e := range membersByPkg[ipath] {
				if names[e.Name] {
					used[e.Key] = true
				}
			}
		}
		// Transitively credit matching selector/composite-key members on types
		// returned or embedded by the directly referenced symbols (e.g. a
		// consumer calls store.GetUser().Email without importing models, or
		// calls a promoted method from an embedded struct in another package).
		if len(directKeys) > 0 && len(names) > 0 {
			seenTypes := map[facts.Key]bool{}
			var queue []facts.Key
			enqueueType := func(tk facts.Key) {
				if tk == "" || seenTypes[tk] || proj.Entities[tk] == nil {
					return
				}
				seenTypes[tk] = true
				queue = append(queue, tk)
			}
			for _, dk := range directKeys {
				if e := proj.Entities[dk]; e != nil && (e.Kind == facts.KindType || e.Kind == facts.KindInterface) {
					enqueueType(dk)
				}
				for _, ref := range proj.SignatureTypes[dk] {
					enqueueType(ref)
				}
			}
			for len(queue) > 0 {
				tk := queue[0]
				queue = queue[1:]
				for _, mem := range membersByType[tk] {
					if names[mem.Name] {
						used[mem.Key] = true
						for _, ref := range proj.SignatureTypes[mem.Key] {
							enqueueType(ref)
						}
					}
				}
				for _, ref := range proj.SignatureTypes[tk] {
					enqueueType(ref)
				}
				for _, emb := range proj.EmbeddedTypes[tk] {
					enqueueType(emb)
				}
			}
		}
	}
	root := cfg.Root
	if root == "" {
		root = proj.Module.Dir
	}
	matchedDirs := 0
	seenRoots := map[string]bool{}
	for _, pattern := range cfg.Consumers {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(root, pattern)
		}
		dirs, _ := filepath.Glob(pattern)
		for _, dir := range dirs {
			// Resolve top-level symlinks so WalkDir descends into symlinked consumer checkouts.
			resolved := dir
			if r, err := filepath.EvalSymlinks(dir); err == nil {
				resolved = r
			}
			clean := filepath.Clean(resolved)
			if seenRoots[clean] {
				continue
			}
			seenRoots[clean] = true
			matchedDirs++
			_ = filepath.WalkDir(resolved, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					name := d.Name()
					if name == "vendor" || name == "testdata" || name == "node_modules" ||
						(strings.HasPrefix(name, ".") && name != "." && name != "..") ||
						strings.HasPrefix(name, "_") {
						return filepath.SkipDir
					}
					// Another checkout of one of this project's modules is not a consumer.
					if data, rerr := os.ReadFile(filepath.Join(path, "go.mod")); rerr == nil && own[modfile.ModulePath(data)] {
						return filepath.SkipDir
					}
					return nil
				}
				if strings.HasSuffix(path, ".go") && !(production && strings.HasSuffix(path, "_test.go")) {
					scan(path)
				}
				return nil
			})
		}
	}
	pkgs := make([]string, 0, len(imported))
	for pkg := range imported {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	return ConsumerUses{
		Entities:    used,
		Packages:    pkgs,
		MatchedDirs: matchedDirs,
	}
}

func consumerProjectModules(root facts.ModuleInfo) []facts.ModuleInfo {
	var mods []facts.ModuleInfo
	seenDir := map[string]bool{}
	if root.Path != "" || len(root.Requires) > 0 {
		mods = append(mods, root)
		seenDir[filepath.Clean(root.Dir)] = true
	}
	for _, sub := range root.WorkspaceModules {
		clean := filepath.Clean(sub.Dir)
		if seenDir[clean] {
			continue
		}
		seenDir[clean] = true
		mods = append(mods, sub)
	}
	return mods
}

func matchesAnyModPath(ipath string, mods []facts.ModuleInfo) bool {
	for _, m := range mods {
		if len(m.Path) > 0 && (ipath == m.Path || strings.HasPrefix(ipath, m.Path+"/")) {
			return true
		}
	}
	return false
}
