// Package loader wraps golang.org/x/tools/go/packages so that every goose
// analysis runs on one type-checked snapshot of the project: full syntax and
// type information for project packages, export-data types for dependencies.
package loader

import (
	"context"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"
)

// Module describes the Go module the project loads from.
type Module struct {
	Path      string // module path from go.mod, empty in GOPATH mode
	Dir       string // directory holding go.mod
	GoVersion string
	// Requires lists every direct (non-indirect) required module path, used
	// by dependency analysis.
	Requires []string
	// IndirectRequires lists the module paths required with // indirect.
	IndirectRequires []string
	// Replaces lists the module paths a replace directive redirects.
	Replaces []string
	// Tools lists Go 1.24+ `tool` directive package paths declared in go.mod.
	Tools []string
	// TransitiveModules lists external module paths imported anywhere in the
	// loaded dependency graph (including transitive deps), used to recognize
	// MVS/CVE version pins in go.mod.
	TransitiveModules []string
	// Vendor is true when a vendor/ directory shadows the module cache.
	Vendor bool
	// WorkFile is the resolved go.work file path, if workspace mode is active.
	WorkFile string
	// Workspaces lists go.work use directories when present, or else this
	// module and Nested, which load through a temporary go.work.
	Workspaces []string
	// Nested lists the directories of nested modules that replace this module
	// with its own directory, when there is no go.work.
	Nested []string
	// WorkspaceModules holds parsed go.mod metadata for each go.work member module.
	WorkspaceModules []Module
}

// Loaded is one analysis snapshot.
type Loaded struct {
	Pkgs   []*packages.Package
	Fset   *token.FileSet
	Module Module
	// Tests reports whether _test.go files were included in this load.
	Tests bool
	// TypeErrors names type-check failures. goose analyzes syntax even when a
	// build is broken, so callers decide how strict to be.
	TypeErrors []string
	// Files indexes parsed project files by absolute path.
	Files map[string]*FileEntry
	// SkippedFiles lists files dropped by the --max-file-size guard. Their
	// uses still count (nothing is falsely dead) but their declarations are
	// not analyzed; callers surface them as workspace diagnostics.
	SkippedFiles []SkippedFile

	mu          sync.Mutex
	typesByPath map[string]*types.Package
	exportFset  *token.FileSet
}

// SkippedFile is one size-guard exclusion.
type SkippedFile struct {
	Path  string // absolute
	Bytes int64
}

// FileEntry is one parsed project file with its type information.
type FileEntry struct {
	Path   string // absolute path
	Pkg    *packages.Package
	Syntax *ast.File
	Types  *types.Package
	Src    []byte // optional pre-read file bytes
	// InTest marks a _test.go file.
	InTest bool
	// Skipped marks a file over the size cap: analyzed for uses and imports
	// only, never for declarations.
	Skipped bool
}

// Options control a load.
type Options struct {
	Dir       string
	Patterns  []string
	Tests     bool
	BuildTags []string
	// MaxFileSizeMB drops files larger than this from analysis (0 = no cap).
	MaxFileSizeMB float64
}

// FindModule walks up from dir looking for go.mod (and/or go.work).
func FindModule(dir string) (Module, error) {
	var m Module
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return m, err
	}
	cur := absDir
	for {
		candidate := filepath.Join(cur, "go.mod")
		data, err := os.ReadFile(candidate)
		if err != nil {
			parent := filepath.Dir(cur)
			if parent == cur {
				wf, ws := findWork(absDir)
				if wf == "" {
					return Module{}, nil
				}
				m.WorkFile = wf
				m.Workspaces = ws
				wfDir := filepath.Dir(wf)
				if absDir == wfDir || strings.HasPrefix(absDir, wfDir+string(filepath.Separator)) {
					m.Dir = wfDir
				} else {
					m.Dir = absDir
				}
				if _, statErr := os.Stat(filepath.Join(m.Dir, "vendor")); statErr == nil {
					m.Vendor = true
				}
				m.WorkspaceModules = parseWorkspaceModules(ws)
				return m, nil
			}
			cur = parent
			continue
		}
		parsed, parseErr := parseGoModFile(cur, candidate, data)
		if parseErr != nil {
			return m, parseErr
		}
		m = parsed
		m.WorkFile, m.Workspaces = findWork(absDir)
		if m.WorkFile == "" && cur == absDir {
			if m.Nested = nestedModules(m); len(m.Nested) > 0 {
				m.Workspaces = append([]string{m.Dir}, m.Nested...)
			}
		}
		if len(m.Workspaces) > 0 {
			m.WorkspaceModules = parseWorkspaceModules(m.Workspaces)
		}
		return m, nil
	}
}

// nestedModules returns the directories under m.Dir whose go.mod replaces m
// with m.Dir, so they build against this checkout and can use symbols that
// nothing in m uses. They are left out when GOWORK=off, when GOFLAGS sets -mod
// (workspace mode rejects most values) and when a vendor directory would be
// bypassed.
func nestedModules(m Module) []string {
	if m.Path == "" || m.Vendor || os.Getenv("GOWORK") == "off" || strings.Contains(os.Getenv("GOFLAGS"), "-mod=") {
		return nil
	}
	var out []string
	_ = filepath.WalkDir(m.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == m.Dir {
			return nil
		}
		if name := d.Name(); name == "vendor" || name == "testdata" || name == "node_modules" ||
			strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return filepath.SkipDir
		}
		gomod := filepath.Join(path, "go.mod")
		data, rerr := os.ReadFile(gomod)
		if rerr != nil {
			return nil
		}
		f, perr := modfile.Parse(gomod, data, nil)
		if perr != nil {
			return nil
		}
		for _, r := range f.Replace {
			target := r.New.Path
			if !filepath.IsAbs(target) {
				target = filepath.Join(path, target)
			}
			if r.Old.Path == m.Path && r.New.Version == "" && filepath.Clean(target) == m.Dir {
				if _, verr := os.Stat(filepath.Join(path, "vendor")); verr != nil {
					out = append(out, path)
				}
				break
			}
		}
		return nil
	})
	return out
}

// workEnv returns the environment for go list: nil, which means the current
// one, or, when mod has Nested modules, one whose GOWORK names a temporary
// go.work that uses them. Call cleanup once go list is done.
func workEnv(mod Module) (env []string, cleanup func(), err error) {
	if len(mod.Nested) == 0 {
		return nil, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "goose-work-")
	if err != nil {
		return nil, nil, err
	}
	goVersion := "1.18"
	for _, m := range append([]Module{mod}, mod.WorkspaceModules...) {
		if m.GoVersion != "" && semver.Compare("v"+m.GoVersion, "v"+goVersion) > 0 {
			goVersion = m.GoVersion
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "go %s\n\nuse (\n", goVersion)
	for _, ws := range mod.Workspaces {
		fmt.Fprintf(&b, "\t%s\n", strconv.Quote(ws))
	}
	b.WriteString(")\n")
	work := filepath.Join(dir, "go.work")
	if err := os.WriteFile(work, []byte(b.String()), 0o644); err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}
	return append(os.Environ(), "GOWORK="+work), func() { _ = os.RemoveAll(dir) }, nil
}

func parseGoModFile(dir, candidate string, data []byte) (Module, error) {
	var m Module
	f, parseErr := modfile.Parse(candidate, data, nil)
	if parseErr != nil {
		return m, fmt.Errorf("invalid go.mod at %s: %w", candidate, parseErr)
	}
	if f.Module != nil {
		m.Path = f.Module.Mod.Path
	}
	m.Dir = dir
	if f.Go != nil {
		m.GoVersion = f.Go.Version
	}
	seen := map[string]bool{}
	for _, req := range f.Require {
		if req.Indirect {
			m.IndirectRequires = append(m.IndirectRequires, req.Mod.Path)
			continue
		}
		if !seen[req.Mod.Path] {
			m.Requires = append(m.Requires, req.Mod.Path)
			seen[req.Mod.Path] = true
		}
	}
	// A replace only changes where a module comes from; it is not a requirement.
	for _, rep := range f.Replace {
		m.Replaces = append(m.Replaces, rep.Old.Path)
	}
	seenTool := map[string]bool{}
	for _, tl := range f.Tool {
		if tl.Path != "" && !seenTool[tl.Path] {
			m.Tools = append(m.Tools, tl.Path)
			seenTool[tl.Path] = true
		}
	}
	if _, statErr := os.Stat(filepath.Join(dir, "vendor")); statErr == nil {
		m.Vendor = true
	}
	return m, nil
}

func parseWorkspaceModules(dirs []string) []Module {
	var out []Module
	for _, d := range dirs {
		candidate := filepath.Join(d, "go.mod")
		data, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		if sub, err := parseGoModFile(d, candidate, data); err == nil {
			out = append(out, sub)
		}
	}
	return out
}

// findWork resolves the active go.work file and its use directories, honoring
// GOWORK=off or a custom GOWORK file path.
func findWork(dir string) (string, []string) {
	if gowork := os.Getenv("GOWORK"); gowork != "" {
		if gowork == "off" {
			return "", nil
		}
		if !filepath.IsAbs(gowork) {
			if abs, err := filepath.Abs(gowork); err == nil {
				gowork = abs
			}
		}
		return parseWorkFile(gowork)
	}
	cur := dir
	for {
		candidate := filepath.Join(cur, "go.work")
		if wf, ws := parseWorkFile(candidate); wf != "" {
			return wf, ws
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil
		}
		cur = parent
	}
}

func parseWorkFile(candidate string) (string, []string) {
	data, err := os.ReadFile(candidate)
	if err != nil {
		return "", nil
	}
	f, parseErr := modfile.ParseWork(candidate, data, nil)
	if parseErr != nil {
		return "", nil
	}
	baseDir := filepath.Dir(candidate)
	var out []string
	for _, use := range f.Use {
		p := use.Path
		if !filepath.IsAbs(p) {
			p = filepath.Join(baseDir, p)
		}
		out = append(out, filepath.Clean(p))
	}
	return candidate, out
}

// Load runs go list plus parse and type-check for the whole project.
func Load(ctx context.Context, opts Options) (*Loaded, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	mod, err := FindModule(opts.Dir)
	if err != nil {
		return nil, err
	}
	if len(opts.Patterns) == 0 {
		opts.Patterns = LoadPatterns(opts.Dir, mod)
	}
	env, cleanup, err := workEnv(mod)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cfg := &packages.Config{
		// No NeedDeps: dependencies take their types from export data instead
		// of being parsed and type-checked from source, which dominated memory.
		// NeedExportFile keeps the export data paths for CompleteTypes.
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedExportFile | packages.NeedTypes |
			packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Dir:     opts.Dir,
		Env:     env,
		Tests:   opts.Tests,
		Context: ctx,
	}
	if len(opts.BuildTags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(opts.BuildTags, ",")}
	}
	pkgs, err := packages.Load(cfg, opts.Patterns...)
	if err != nil {
		return nil, fmt.Errorf("go/packages: %w", err)
	}
	out := &Loaded{Pkgs: pkgs, Files: map[string]*FileEntry{}, Tests: opts.Tests}
	skipSeen := map[string]bool{}
	if len(pkgs) > 0 && pkgs[0].Fset != nil {
		out.Fset = pkgs[0].Fset
	}
	if out.Fset == nil {
		out.Fset = token.NewFileSet()
	}
	for _, p := range pkgs {
		// The `.test` binary package contributes a generated test-main file
		// that lives in the build cache; goose must never analyze it.
		if strings.HasSuffix(p.PkgPath, ".test") || strings.HasSuffix(p.ID, ".test") {
			continue
		}
		for _, e := range p.Errors {
			out.TypeErrors = append(out.TypeErrors, e.Error())
		}
		for i, file := range p.Syntax {
			if file == nil {
				continue
			}
			path := ""
			if i < len(p.CompiledGoFiles) {
				path = p.CompiledGoFiles[i]
			} else if i < len(p.GoFiles) {
				path = p.GoFiles[i]
			}
			if path == "" {
				continue
			}
			if _, ok := out.Files[path]; !ok {
				entry := &FileEntry{
					Path:   path,
					Pkg:    p,
					Syntax: file,
					Types:  p.Types,
					InTest: strings.HasSuffix(path, "_test.go"),
				}
				if opts.MaxFileSizeMB > 0 {
					if st, err := os.Stat(path); err == nil && st.Size() > int64(opts.MaxFileSizeMB*1024*1024) {
						entry.Skipped = true
						if !skipSeen[path] {
							skipSeen[path] = true
							out.SkippedFiles = append(out.SkippedFiles, SkippedFile{Path: path, Bytes: st.Size()})
						}
					}
				}
				out.Files[path] = entry
			} else if opts.MaxFileSizeMB > 0 && !out.Files[path].Skipped {
				// keep first; nothing to do
			}
		}
	}
	out.Module = mod
	out.Module.TransitiveModules = collectTransitiveModules(out)
	if len(out.Files) == 0 {
		if len(out.TypeErrors) > 0 {
			return out, fmt.Errorf("no Go files could be parsed: %s", out.TypeErrors[0])
		}
		return out, fmt.Errorf("no Go packages found under %s", opts.Dir)
	}
	return out, nil
}

// LoadPatterns returns the go list patterns for dir: ./... for a module, plus
// the workspace modules inside dir. A workspace without a module at dir loads
// all of its modules.
func LoadPatterns(dir string, mod Module) []string {
	if len(mod.Workspaces) == 0 {
		return []string{"./..."}
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return []string{"./..."}
	}
	var patterns []string
	seen := map[string]bool{}
	for _, ws := range mod.Workspaces {
		pat := ""
		if rel, rerr := filepath.Rel(absDir, ws); rerr == nil {
			rel = filepath.ToSlash(rel)
			switch {
			case rel == ".":
				pat = "./..."
			case !strings.HasPrefix(rel, ".."):
				pat = "./" + rel + "/..."
			default:
				if mod.Path != "" {
					continue // a parent go.work: stay inside this module's tree
				}
				pat = rel + "/..."
			}
		} else {
			pat = filepath.ToSlash(filepath.Join(ws, "..."))
		}
		if pat != "" && !seen[pat] {
			seen[pat] = true
			patterns = append(patterns, pat)
		}
	}
	if mod.Path != "" && !seen["./..."] {
		patterns = append([]string{"./..."}, patterns...)
	}
	if len(patterns) == 0 {
		return []string{"./..."}
	}
	return patterns
}

// LoadSyntax discovers and parses project .go files directly via go/build and
// go/parser without spawning a `go list` or type-checking subprocess. Use it
// for syntax- and import-only commands (dupes, list, architecture).
func LoadSyntax(_ context.Context, opts Options) (*Loaded, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	absDir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	mod, err := FindModule(absDir)
	if err != nil {
		return nil, err
	}
	bctx := syntaxBuildContext(opts)
	out := &Loaded{
		Fset:   token.NewFileSet(),
		Module: mod,
		Files:  map[string]*FileEntry{},
		Tests:  opts.Tests,
	}
	wsMods, walkRoots := collectSyntaxWalkRoots(absDir, mod)
	pkgByDir := map[string]*packages.Package{}
	for _, walkRoot := range walkRoots {
		werr := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
			return visitSyntaxEntry(walkRoot, path, d, walkErr, absDir, mod, wsMods, opts, &bctx, pkgByDir, out)
		})
		if werr != nil && err == nil {
			err = werr
		}
	}
	if err != nil {
		return nil, err
	}
	if len(out.Files) == 0 {
		if len(out.TypeErrors) > 0 {
			return out, fmt.Errorf("no Go files could be parsed: %s", out.TypeErrors[0])
		}
		return out, fmt.Errorf("no Go packages found under %s", opts.Dir)
	}
	return out, nil
}

func syntaxBuildContext(opts Options) build.Context {
	bctx := build.Default
	if v := os.Getenv("GOOS"); v != "" {
		bctx.GOOS = v
	}
	if v := os.Getenv("GOARCH"); v != "" {
		bctx.GOARCH = v
	}
	if v := os.Getenv("CGO_ENABLED"); v != "" {
		bctx.CgoEnabled = v == "1"
	}
	if goFlagsTags := parseGoFlagsBuildTags(os.Getenv("GOFLAGS")); len(goFlagsTags) > 0 {
		bctx.BuildTags = append(append([]string{}, bctx.BuildTags...), goFlagsTags...)
	}
	if len(opts.BuildTags) > 0 {
		bctx.BuildTags = append(append([]string{}, bctx.BuildTags...), opts.BuildTags...)
	}
	return bctx
}

func collectSyntaxWalkRoots(absDir string, mod Module) (map[string]Module, []string) {
	wsMods := map[string]Module{}
	walkRoots := []string{absDir}
	seenRoot := map[string]bool{absDir: true}
	realAbs, _ := filepath.EvalSymlinks(absDir)
	if realAbs != "" {
		seenRoot[realAbs] = true
	}
	for _, ws := range mod.Workspaces {
		wm, werr := FindModule(ws)
		if werr != nil || wm.Dir == "" {
			continue
		}
		wsMods[wm.Dir] = wm
		realDir := wm.Dir
		if r, rerr := filepath.EvalSymlinks(wm.Dir); rerr == nil && r != "" {
			realDir = r
			wsMods[realDir] = wm
		}
		underAbs := wm.Dir == absDir || strings.HasPrefix(wm.Dir, absDir+string(filepath.Separator)) ||
			(realAbs != "" && (realDir == realAbs || strings.HasPrefix(realDir, realAbs+string(filepath.Separator))))
		if !underAbs && !seenRoot[wm.Dir] && !seenRoot[realDir] {
			seenRoot[wm.Dir] = true
			seenRoot[realDir] = true
			walkRoots = append(walkRoots, wm.Dir)
		}
	}
	return wsMods, walkRoots
}

func visitSyntaxEntry(walkRoot, path string, d fs.DirEntry, walkErr error, absDir string, mod Module, wsMods map[string]Module, opts Options, bctx *build.Context, pkgByDir map[string]*packages.Package, out *Loaded) error {
	if walkErr != nil {
		return nil
	}
	if d.IsDir() {
		return checkSyntaxDir(walkRoot, path, d.Name(), wsMods)
	}
	if d.Type()&fs.ModeSymlink != 0 {
		if st, serr := os.Stat(path); serr != nil || st.IsDir() {
			return nil
		}
	}
	name := d.Name()
	if !strings.HasSuffix(name, ".go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return nil
	}
	inTest := strings.HasSuffix(name, "_test.go")
	if inTest && !opts.Tests {
		return nil
	}
	dir := filepath.Dir(path)
	if match, matchErr := bctx.MatchFile(dir, name); matchErr == nil && !match {
		return nil
	}
	parseAndRegisterSyntaxFile(path, dir, inTest, d, absDir, mod, wsMods, opts, pkgByDir, out)
	return nil
}

func checkSyntaxDir(walkRoot, path, name string, wsMods map[string]Module) error {
	if path == walkRoot {
		return nil
	}
	if name == "vendor" || name == "testdata" || name == "node_modules" ||
		strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return filepath.SkipDir
	}
	if _, ok := wsMods[path]; !ok {
		if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
			return filepath.SkipDir
		}
	}
	return nil
}

func parseAndRegisterSyntaxFile(path, dir string, inTest bool, d fs.DirEntry, absDir string, mod Module, wsMods map[string]Module, opts Options, pkgByDir map[string]*packages.Package, out *Loaded) {
	var skipped bool
	if opts.MaxFileSizeMB > 0 {
		if info, infoErr := d.Info(); infoErr == nil && info.Size() > int64(opts.MaxFileSizeMB*1024*1024) {
			skipped = true
			out.SkippedFiles = append(out.SkippedFiles, SkippedFile{Path: path, Bytes: info.Size()})
		}
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		return
	}
	syntax, parseErr := parser.ParseFile(out.Fset, path, data, parser.ParseComments)
	if parseErr != nil {
		out.TypeErrors = append(out.TypeErrors, parseErr.Error())
	}
	if syntax == nil || syntax.Name == nil || syntax.Name.Name == "" {
		return
	}
	p, ok := pkgByDir[dir]
	if !ok {
		pkgPath := resolveSyntaxPkgPath(dir, absDir, mod, wsMods)
		p = &packages.Package{
			ID:      pkgPath,
			PkgPath: pkgPath,
			Name:    syntax.Name.Name,
			Fset:    out.Fset,
		}
		pkgByDir[dir] = p
		out.Pkgs = append(out.Pkgs, p)
	} else if !inTest && strings.HasSuffix(p.Name, "_test") {
		p.Name = syntax.Name.Name
	}
	p.GoFiles = append(p.GoFiles, path)
	p.CompiledGoFiles = append(p.CompiledGoFiles, path)
	p.Syntax = append(p.Syntax, syntax)
	out.Files[path] = &FileEntry{
		Path:    path,
		Pkg:     p,
		Syntax:  syntax,
		Src:     data,
		InTest:  inTest,
		Skipped: skipped,
	}
}

// parseGoFlagsBuildTags extracts build tags configured via GOFLAGS (-tags=... or -tags ...).
func parseGoFlagsBuildTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune
	for _, r := range raw {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	var tags []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		var val string
		switch {
		case arg == "-tags" || arg == "--tags":
			if i+1 < len(args) {
				i++
				val = args[i]
			}
		case strings.HasPrefix(arg, "-tags="):
			val = strings.TrimPrefix(arg, "-tags=")
		case strings.HasPrefix(arg, "--tags="):
			val = strings.TrimPrefix(arg, "--tags=")
		}
		if val == "" {
			continue
		}
		for _, tok := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			if tok != "" {
				tags = append(tags, tok)
			}
		}
	}
	return tags
}

func resolveSyntaxPkgPath(dir, absRoot string, mod Module, wsMods map[string]Module) string {
	for wsDir, wm := range wsMods {
		if dir == wsDir {
			if wm.Path != "" {
				return wm.Path
			}
		} else if strings.HasPrefix(dir, wsDir+string(filepath.Separator)) && wm.Path != "" {
			rel, _ := filepath.Rel(wsDir, dir)
			return wm.Path + "/" + filepath.ToSlash(rel)
		}
	}
	if mod.Dir != "" && mod.Path != "" {
		if dir == mod.Dir {
			return mod.Path
		}
		if strings.HasPrefix(dir, mod.Dir+string(filepath.Separator)) {
			rel, _ := filepath.Rel(mod.Dir, dir)
			return mod.Path + "/" + filepath.ToSlash(rel)
		}
	}
	rel, err := filepath.Rel(absRoot, dir)
	if err != nil || rel == "." {
		if mod.Path != "" {
			return mod.Path
		}
		return filepath.Base(absRoot)
	}
	if mod.Path != "" {
		return mod.Path + "/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(rel)
}

// LoadMeta runs go list to collect package metadata, import graphs, file lists,
// and compiled export-data paths without parsing ASTs or type-checking every
// package into memory at once. Pair with CheckPackage (via facts.BuildStreaming)
// to keep peak Syntax + TypesInfo memory bounded to one package at a time.
func LoadMeta(ctx context.Context, opts Options) (*Loaded, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	mod, err := FindModule(opts.Dir)
	if err != nil {
		return nil, err
	}
	if len(opts.Patterns) == 0 {
		opts.Patterns = LoadPatterns(opts.Dir, mod)
	}
	env, cleanup, err := workEnv(mod)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cfg := &packages.Config{
		// Metadata + export files only (no NeedSyntax/NeedTypes/NeedTypesInfo):
		// NeedDeps here populates dep.PkgPath, dep.Imports, and dep.ExportFile
		// without parsing or type-checking dependencies from source.
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedDeps | packages.NeedExportFile | packages.NeedModule,
		Dir:     opts.Dir,
		Env:     env,
		Tests:   opts.Tests,
		Context: ctx,
	}
	if len(opts.BuildTags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(opts.BuildTags, ",")}
	}
	pkgs, err := packages.Load(cfg, opts.Patterns...)
	if err != nil {
		return nil, fmt.Errorf("go/packages: %w", err)
	}
	out := &Loaded{
		Pkgs:       pkgs,
		Fset:       token.NewFileSet(),
		exportFset: token.NewFileSet(),
		Files:      map[string]*FileEntry{},
		Tests:      opts.Tests,
		Module:     mod,
	}
	out.Module.TransitiveModules = collectTransitiveModules(out)
	skipSeen := map[string]bool{}
	for _, p := range pkgs {
		if isTestMainPkg(p) {
			continue
		}
		for _, e := range p.Errors {
			out.TypeErrors = append(out.TypeErrors, e.Error())
		}
		files := p.CompiledGoFiles
		if len(files) == 0 {
			files = p.GoFiles
		}
		for _, path := range files {
			if path == "" {
				continue
			}
			if _, ok := out.Files[path]; ok {
				continue
			}
			entry := &FileEntry{
				Path:   path,
				Pkg:    p,
				InTest: strings.HasSuffix(path, "_test.go"),
			}
			if opts.MaxFileSizeMB > 0 {
				if st, serr := os.Stat(path); serr == nil && st.Size() > int64(opts.MaxFileSizeMB*1024*1024) {
					entry.Skipped = true
					if !skipSeen[path] {
						skipSeen[path] = true
						out.SkippedFiles = append(out.SkippedFiles, SkippedFile{Path: path, Bytes: st.Size()})
					}
				}
			}
			out.Files[path] = entry
		}
	}
	if len(out.Files) == 0 {
		if len(out.TypeErrors) > 0 {
			return out, fmt.Errorf("no Go files could be parsed: %s", out.TypeErrors[0])
		}
		return out, fmt.Errorf("no Go packages found under %s", opts.Dir)
	}
	return out, nil
}

func isTestMainPkg(p *packages.Package) bool {
	return p == nil || strings.HasSuffix(p.PkgPath, ".test") || strings.HasSuffix(p.ID, ".test")
}

// IsTestVariant reports whether p is a test-augmented or external test package
// produced by go/packages under Tests: true.
func IsTestVariant(p *packages.Package) bool {
	return p != nil && strings.Contains(p.ID, " [") && strings.HasSuffix(p.ID, ".test]")
}

// OrderedProjectWaves partitions project packages into independent dependency
// waves: every package in wave k depends only on packages in waves < k, so
// packages within a wave can be parsed and type-checked concurrently in small
// bounded batches without cross-package races.
func (l *Loaded) OrderedProjectWaves() [][]*packages.Package {
	var nonTest, inPkgTests, extTests []*packages.Package
	byPath := map[string]*packages.Package{}
	for _, p := range l.Pkgs {
		if isTestMainPkg(p) || !l.IsProjectPkg(p) {
			continue
		}
		if strings.HasSuffix(p.PkgPath, "_test") {
			extTests = append(extTests, p)
			continue
		}
		if IsTestVariant(p) {
			inPkgTests = append(inPkgTests, p)
			continue
		}
		nonTest = append(nonTest, p)
		if _, exists := byPath[p.PkgPath]; !exists {
			byPath[p.PkgPath] = p
		}
	}
	sort.Slice(nonTest, func(i, j int) bool { return nonTest[i].ID < nonTest[j].ID })
	sort.Slice(inPkgTests, func(i, j int) bool { return inPkgTests[i].ID < inPkgTests[j].ID })
	sort.Slice(extTests, func(i, j int) bool { return extTests[i].ID < extTests[j].ID })

	// Compute topological wave depth by memoized DFS. Because nonTest is
	// already sorted by ID, bucketing into waves preserves deterministic order
	// with O(V+E) work and no sorting inside loops.
	depth := make(map[*packages.Package]int, len(nonTest))
	state := make(map[*packages.Package]int, len(nonTest)) // 0=unvisited, 1=visiting, 2=done, 3=cyclic
	maxDepth := -1
	var computeDepth func(p *packages.Package) (int, bool)
	computeDepth = func(p *packages.Package) (int, bool) {
		switch state[p] {
		case 2:
			return depth[p], false
		case 1, 3:
			return 0, true
		}
		state[p] = 1
		d := 0
		for _, dep := range p.Imports {
			dp := byPath[dep.PkgPath]
			if dp == nil || dp == p {
				continue
			}
			dd, cyc := computeDepth(dp)
			if cyc {
				state[p] = 3
				return 0, true
			}
			if dd+1 > d {
				d = dd + 1
			}
		}
		state[p] = 2
		depth[p] = d
		if d > maxDepth {
			maxDepth = d
		}
		return d, false
	}
	for _, p := range nonTest {
		computeDepth(p)
	}
	var waves [][]*packages.Package
	if maxDepth >= 0 {
		waves = make([][]*packages.Package, maxDepth+1)
	}
	var cyclic []*packages.Package
	for _, p := range nonTest {
		if state[p] == 3 {
			cyclic = append(cyclic, p)
		} else {
			waves[depth[p]] = append(waves[depth[p]], p)
		}
	}
	// Compact any empty slots (not expected for DAGs, defensive).
	out := waves[:0]
	for _, w := range waves {
		if len(w) > 0 {
			out = append(out, w)
		}
	}
	if len(cyclic) > 0 {
		out = append(out, cyclic)
	}
	if len(inPkgTests) > 0 {
		out = append(out, inPkgTests)
	}
	if len(extTests) > 0 {
		out = append(out, extTests)
	}
	return out
}

// CheckPackage parses and type-checks a single metadata-loaded project package
// using shared export-data/in-memory dependency types. Safe for concurrent use
// across independent packages in the same dependency wave. Callers should
// discard the returned syntax, srcs, and info immediately after extracting
// facts so peak memory stays bounded to one small batch at a time.
func (l *Loaded) CheckPackage(p *packages.Package) (syntax []*ast.File, paths []string, srcs [][]byte, info *types.Info, tpkg *types.Package) {
	files := p.CompiledGoFiles
	if len(files) == 0 {
		files = p.GoFiles
	}
	l.mu.Lock()
	if l.Fset == nil {
		l.Fset = token.NewFileSet()
	}
	if l.exportFset == nil {
		l.exportFset = token.NewFileSet()
	}
	fset := l.Fset
	l.mu.Unlock()

	var localErrs []string
	syntax = make([]*ast.File, 0, len(files))
	paths = make([]string, 0, len(files))
	srcs = make([][]byte, 0, len(files))
	for _, path := range files {
		if path == "" {
			continue
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			localErrs = append(localErrs, rerr.Error())
			continue
		}
		f, perr := parser.ParseFile(fset, path, data, parser.ParseComments)
		if perr != nil {
			localErrs = append(localErrs, perr.Error())
		}
		if f == nil {
			continue
		}
		syntax = append(syntax, f)
		paths = append(paths, path)
		srcs = append(srcs, data)
	}
	if len(syntax) == 0 {
		if len(localErrs) > 0 {
			l.mu.Lock()
			l.TypeErrors = append(l.TypeErrors, localErrs...)
			l.mu.Unlock()
		}
		return syntax, paths, srcs, nil, nil
	}
	info = &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	sizes := types.SizesFor("gc", runtime.GOARCH)
	if sizes == nil {
		sizes = &types.StdSizes{WordSize: 8, MaxAlign: 8}
	}
	tcfg := &types.Config{
		Importer: &metaImporter{loaded: l, pkg: p},
		Sizes:    sizes,
		Error: func(err error) {
			localErrs = append(localErrs, err.Error())
		},
	}
	if p.Module != nil && p.Module.GoVersion != "" {
		tcfg.GoVersion = "go" + strings.TrimPrefix(p.Module.GoVersion, "go")
	}
	tpkg, _ = tcfg.Check(p.PkgPath, fset, syntax, info)

	l.mu.Lock()
	if len(localErrs) > 0 {
		l.TypeErrors = append(l.TypeErrors, localErrs...)
	}
	p.Types = tpkg
	if !IsTestVariant(p) && tpkg != nil {
		if l.typesByPath == nil {
			l.typesByPath = map[string]*types.Package{}
		}
		l.typesByPath[p.PkgPath] = tpkg
	}
	l.mu.Unlock()
	return syntax, paths, srcs, info, tpkg
}

type metaImporter struct {
	loaded     *Loaded
	pkg        *packages.Package
	inProgress map[string]bool
	lockHeld   bool
}

func (m *metaImporter) Import(path string) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	l := m.loaded
	if !m.lockHeld {
		l.mu.Lock()
		defer l.mu.Unlock()
	}
	if l.typesByPath == nil {
		l.typesByPath = map[string]*types.Package{}
	}
	dep := m.pkg.Imports[path]
	// External _test packages import the test-augmented variant (e.g.
	// export_test.go hooks); prefer its in-memory Types when already checked.
	if dep != nil && IsTestVariant(dep) && dep.Types != nil {
		return dep.Types, nil
	}
	lookupPath := path
	if dep != nil && dep.PkgPath != "" {
		lookupPath = dep.PkgPath
	}
	if existing := l.typesByPath[lookupPath]; existing != nil && existing.Complete() {
		if dep != nil && dep.Types == nil {
			dep.Types = existing
		}
		return existing, nil
	}
	if dep != nil && dep.ExportFile != "" {
		if tp := l.completeTypesLocked(dep); tp != nil {
			return tp, nil
		}
	}
	if existing := l.typesByPath[lookupPath]; existing != nil {
		return existing, nil
	}
	// Fallback when go list -export produced no export file for a dependency
	// (e.g. an incomplete transitive dep): type-check it from its source files,
	// matching go/packages's fallback behavior.
	if dep != nil && !m.inProgress[lookupPath] {
		files := dep.CompiledGoFiles
		if len(files) == 0 {
			files = dep.GoFiles
		}
		if len(files) > 0 {
			if m.inProgress == nil {
				m.inProgress = map[string]bool{}
			}
			m.inProgress[lookupPath] = true
			defer delete(m.inProgress, lookupPath)
			fset := l.exportFset
			if fset == nil {
				fset = l.Fset
			}
			var syntax []*ast.File
			for _, fp := range files {
				if f, err := parser.ParseFile(fset, fp, nil, 0); err == nil && f != nil {
					syntax = append(syntax, f)
				}
			}
			if len(syntax) > 0 {
				sizes := types.SizesFor("gc", runtime.GOARCH)
				if sizes == nil {
					sizes = &types.StdSizes{WordSize: 8, MaxAlign: 8}
				}
				subCfg := &types.Config{
					Importer: &metaImporter{loaded: l, pkg: dep, inProgress: m.inProgress, lockHeld: true},
					Sizes:    sizes,
					Error:    func(error) {},
				}
				if dep.Module != nil && dep.Module.GoVersion != "" {
					subCfg.GoVersion = "go" + strings.TrimPrefix(dep.Module.GoVersion, "go")
				}
				tpkg, _ := subCfg.Check(lookupPath, fset, syntax, nil)
				if tpkg != nil {
					dep.Types = tpkg
					l.typesByPath[lookupPath] = tpkg
					return tpkg, nil
				}
			}
		}
	}
	if tp, err := importer.Default().Import(lookupPath); err == nil && tp != nil {
		l.typesByPath[lookupPath] = tp
		return tp, nil
	}
	return nil, fmt.Errorf("could not import %s", path)
}

// Release drops ASTs, TypesInfo, dependency type scopes, and import closures
// once facts have been built, keeping only lightweight package stubs and
// metadata needed by downstream reporting and diagnostics.
func (l *Loaded) Release() {
	if l == nil {
		return
	}
	if len(l.Pkgs) > 0 {
		stubs := make([]*packages.Package, len(l.Pkgs))
		for i, p := range l.Pkgs {
			if p != nil {
				stubs[i] = &packages.Package{ID: p.ID, PkgPath: p.PkgPath, Name: p.Name}
			}
		}
		l.Pkgs = stubs
	}
	l.Files = map[string]*FileEntry{}
	l.typesByPath = nil
	l.exportFset = nil
	l.Fset = token.NewFileSet()
}

// CompleteTypes returns p.Types with every declaration of p present. Load
// reads export data only for the project's direct imports, so an indirect
// dependency may hold only the objects those imports mention (or nil if no
// direct import's export data referenced it). Reading p's own export data into
// a shared package view fills it in while preserving object identity.
func (l *Loaded) CompleteTypes(p *packages.Package) *types.Package {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.completeTypesLocked(p)
}

func (l *Loaded) completeTypesLocked(p *packages.Package) *types.Package {
	if p == nil {
		return nil
	}
	if p.Types != nil && p.Types.Complete() {
		return p.Types
	}
	if p.ExportFile == "" {
		return p.Types
	}
	if l.typesByPath == nil {
		l.typesByPath = map[string]*types.Package{}
		packages.Visit(l.Pkgs, func(q *packages.Package) bool {
			if q.Types != nil {
				prev := l.typesByPath[q.PkgPath]
				if prev == nil || (!prev.Complete() && q.Types.Complete()) {
					l.typesByPath[q.PkgPath] = q.Types
				}
			}
			return true
		}, nil)
	}
	if existing := l.typesByPath[p.PkgPath]; existing != nil && existing.Complete() {
		p.Types = existing
		return existing
	}
	f, err := os.Open(p.ExportFile)
	if err != nil {
		return p.Types
	}
	defer f.Close()
	r, err := gcexportdata.NewReader(f)
	if err != nil {
		return p.Types
	}
	fset := l.exportFset
	if fset == nil {
		fset = l.Fset
	}
	tp, err := gcexportdata.Read(r, fset, l.typesByPath, p.PkgPath)
	if err == nil && tp != nil {
		p.Types = tp
		l.typesByPath[p.PkgPath] = tp
	}
	return p.Types
}

// IsProjectPkg reports whether a package belongs to the analyzed project
// rather than to the standard library or a dependency.
func (l *Loaded) IsProjectPkg(p *packages.Package) bool {
	if p == nil || p.PkgPath == "unsafe" || p.PkgPath == "builtin" {
		return false
	}
	if p.Module != nil && p.Module.Path != "" {
		if l.Module.Path != "" && p.Module.Path == l.Module.Path {
			return true
		}
		for _, wm := range l.Module.WorkspaceModules {
			if wm.Path != "" && p.Module.Path == wm.Path {
				return true
			}
		}
		// Package explicitly declares ownership by a different external module
		// (e.g., an external nested submodule github.com/org/platform/sdk).
		if l.Module.Path != "" || len(l.Module.WorkspaceModules) > 0 {
			return false
		}
	}
	if l.Module.Path != "" {
		if p.PkgPath == l.Module.Path || strings.HasPrefix(p.PkgPath, l.Module.Path+"/") {
			return true
		}
	}
	// GOPATH or multi-module workspace mode: judge by file location.
	for _, f := range p.GoFiles {
		if _, ok := l.Files[f]; ok {
			return true
		}
	}
	return false
}

func collectTransitiveModules(l *Loaded) []string {
	if l == nil || len(l.Pkgs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	packages.Visit(l.Pkgs, func(p *packages.Package) bool {
		if p == nil || p.Module == nil || p.Module.Path == "" {
			return true
		}
		if !l.IsProjectPkg(p) {
			seen[p.Module.Path] = true
		}
		return true
	}, nil)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// ProjectPackages returns the packages the module owns.
func (l *Loaded) ProjectPackages() []*packages.Package {
	var out []*packages.Package
	for _, p := range l.Pkgs {
		if l.IsProjectPkg(p) {
			out = append(out, p)
		}
	}
	return out
}

// ProjectFiles returns every analyzed project file.
func (l *Loaded) ProjectFiles() []*FileEntry {
	var out []*FileEntry
	for _, entry := range l.Files {
		if l.IsProjectPkg(entry.Pkg) {
			out = append(out, entry)
		}
	}
	return out
}
