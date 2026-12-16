package deadcode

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

	"github.com/death1ord/goose/internal/facts"
)

// consumerUses parses, syntax only, the Go files of the modules under
// cfg.Consumers and returns the project entities they use and the project
// packages they import. A file that imports a project package uses its
// members written as pkg.Name, and the methods and fields of that package
// named in any selector or composite-literal key of the file.
func (a *Analysis) consumerUses() (map[facts.Key]bool, []string) {
	if len(a.Cfg.Consumers) == 0 {
		return nil, nil
	}
	mods := projectModules(a.Proj.Module)
	own := map[string]bool{}
	for _, m := range mods {
		own[m.Path] = true
	}
	pkgNames := map[string]string{}
	for _, ff := range a.Proj.Files {
		if ff != nil && !ff.InTest {
			pkgNames[ff.PkgPath] = ff.PkgName
		}
	}
	members := map[string][]*facts.Entity{}
	for _, e := range a.Proj.Entities {
		if e != nil && (e.Kind == facts.KindMethod || e.Kind == facts.KindField) {
			members[e.PkgPath] = append(members[e.PkgPath], e)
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
		for _, imp := range f.Imports {
			ipath, _ := strconv.Unquote(imp.Path.Value)
			if !matchesAnyModulePath(ipath, mods) {
				continue
			}
			imported[ipath] = true
			name := pkgNames[ipath]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			if name != "" && name != "_" && name != "." {
				local[name] = ipath
			}
		}
		if len(local) == 0 {
			return
		}
		if f, err = parser.ParseFile(fset, path, nil, parser.SkipObjectResolution); err != nil {
			return
		}
		names := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				names[x.Sel.Name] = true
				if id, ok := x.X.(*ast.Ident); ok && local[id.Name] != "" {
					for _, kind := range []facts.Kind{facts.KindFunc, facts.KindType, facts.KindInterface, facts.KindConst, facts.KindVar} {
						used[facts.MakeKey(kind, local[id.Name], "", x.Sel.Name)] = true
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok {
					names[id.Name] = true
				}
			}
			return true
		})
		for _, ipath := range local {
			for _, e := range members[ipath] {
				if names[e.Name] {
					used[e.Key] = true
				}
			}
		}
	}
	root := a.Cfg.Root
	if root == "" {
		root = a.Proj.Module.Dir
	}
	for _, pattern := range a.Cfg.Consumers {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(root, pattern)
		}
		dirs, _ := filepath.Glob(pattern)
		for _, dir := range dirs {
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					name := d.Name()
					if name == "vendor" || name == "testdata" || name == "node_modules" ||
						strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
						return filepath.SkipDir
					}
					// Another checkout of one of this project's modules is not a consumer.
					if data, rerr := os.ReadFile(filepath.Join(path, "go.mod")); rerr == nil && own[modfile.ModulePath(data)] {
						return filepath.SkipDir
					}
					return nil
				}
				if strings.HasSuffix(path, ".go") && !(a.Opts.Production && strings.HasSuffix(path, "_test.go")) {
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
	return used, pkgs
}
