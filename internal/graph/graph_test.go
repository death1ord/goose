package graph

import (
	"strings"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
)

// project builds a facts.Project from a map of package path -> imported
// project package paths, so the graph can be tested without the loader.
func project(pkgImports map[string][]string) *facts.Project {
	p := &facts.Project{
		Files:     map[string]*facts.FileFacts{},
		EntryPkgs: map[string]bool{},
	}
	for pkg, imps := range pkgImports {
		var ii []facts.ImportInfo
		for _, in := range imps {
			ii = append(ii, facts.ImportInfo{Path: in})
		}
		key := "/abs/" + pkg + "/x.go"
		p.Files[key] = &facts.FileFacts{
			Path: key, Rel: pkg + "/x.go", PkgPath: pkg, Imports: ii,
		}
	}
	return p
}

func TestCyclesDetectsLoop(t *testing.T) {
	g := Build(project(map[string][]string{
		"a": {"b"},
		"b": {"a"},
	}))
	cycles := g.Cycles()
	if len(cycles) != 1 {
		t.Fatalf("want 1 cycle, got %d: %v", len(cycles), cycles)
	}
	got := map[string]bool{}
	for _, p := range cycles[0] {
		got[p] = true
	}
	if !got["a"] || !got["b"] || len(cycles[0]) != 2 {
		t.Errorf("cycle members = %v, want {a,b}", cycles[0])
	}
}

func TestCyclesLongRing(t *testing.T) {
	g := Build(project(map[string][]string{
		"a": {"b"},
		"b": {"c"},
		"c": {"a"},
	}))
	cycles := g.Cycles()
	if len(cycles) != 1 || len(cycles[0]) != 3 {
		t.Fatalf("want one 3-cycle, got %v", cycles)
	}
}

func TestNoCyclesInDAG(t *testing.T) {
	g := Build(project(map[string][]string{
		"a": {"b", "c"},
		"b": {"d"},
		"c": {"d"},
		"d": {},
	}))
	if cycles := g.Cycles(); len(cycles) != 0 {
		t.Fatalf("DAG must have no cycles, got %v", cycles)
	}
}

func TestCyclesIgnoreTestOnlyEdges(t *testing.T) {
	p := project(map[string][]string{"a": {}, "b": {}})
	// a's tests import b and b's tests import a: each test binary sees one
	// edge only, so go accepts it.
	for pkg, imp := range map[string]string{"a": "b", "b": "a"} {
		key := "/abs/" + pkg + "/x_test.go"
		p.Files[key] = &facts.FileFacts{
			Path: key, Rel: pkg + "/x_test.go", PkgPath: pkg, InTest: true,
			Imports: []facts.ImportInfo{{Path: imp}},
		}
	}
	g := Build(p)
	if cycles := g.Cycles(); len(cycles) != 0 {
		t.Errorf("test-only edges must not form a cycle, got %v", cycles)
	}
	// Imports keeps test edges: reachability follows them.
	if imps := g.Imports["a"]; len(imps) != 1 || imps[0] != "b" {
		t.Errorf("Imports[a] = %v, want [b] from a's test", imps)
	}
}

func TestReachableFromEntry(t *testing.T) {
	p := project(map[string][]string{
		"main":  {"api"},
		"api":   {"store"},
		"store": {},
		"dead":  {},
	})
	p.EntryPkgs["main"] = true
	cfg := config.Defaults()
	g := Build(p)
	got := g.ReachablePackages(cfg, false)
	if !got["main"] || !got["api"] || !got["store"] {
		t.Errorf("reachable missing nodes: %v", got)
	}
	if got["dead"] {
		t.Error("dead must not be reachable")
	}
}

func TestReachableFromTestedPackages(t *testing.T) {
	p := project(map[string][]string{
		"main":       {},
		"e2e":        {},
		"fixtures":   {},
		"mainhelper": {},
	})
	p.EntryPkgs["main"] = true
	p.Files["/abs/main/x_test.go"] = &facts.FileFacts{
		Path: "/abs/main/x_test.go", Rel: "main/x_test.go", PkgPath: "main", InTest: true,
		Imports: []facts.ImportInfo{{Path: "mainhelper"}},
	}
	p.Files["/abs/e2e/x_test.go"] = &facts.FileFacts{
		Path: "/abs/e2e/x_test.go", Rel: "e2e/x_test.go", PkgPath: "e2e", InTest: true,
		Imports: []facts.ImportInfo{{Path: "fixtures"}},
	}
	cfg := config.Defaults()
	g := Build(p)
	if got := g.ReachablePackages(cfg, false); got["e2e"] || got["fixtures"] || got["mainhelper"] {
		t.Errorf("without tests, test-only roots and edges must stay unreachable: %v", got)
	}
	if got := g.ReachablePackages(cfg, true); !got["e2e"] || !got["fixtures"] || !got["mainhelper"] {
		t.Errorf("with tests, tested packages and test imports must be reachable: %v", got)
	}
}

func TestEntryPackagesIncludesConfigGlobs(t *testing.T) {
	p := project(map[string][]string{"lib": {}})
	cfg := config.Defaults()
	cfg.Entry = []string{"lib"}
	g := Build(p)
	entries := g.EntryPackages(cfg)
	found := false
	for _, e := range entries {
		if e == "lib" {
			found = true
		}
	}
	if !found {
		t.Errorf("config entry glob should add lib, got %v", entries)
	}
}

func TestEntryPackagesMatchesFileRelPath(t *testing.T) {
	p := project(map[string][]string{"cmd/app": {}})
	cfg := config.Defaults()
	cfg.Entry = []string{"cmd/app/x.go"}
	g := Build(p)
	entries := g.EntryPackages(cfg)
	found := false
	for _, e := range entries {
		if e == "cmd/app" {
			found = true
		}
	}
	if !found {
		t.Errorf("config entry file rel path should add cmd/app, got %v", entries)
	}
}

// In a go.work workspace each module is judged on its own: the library
// module's non-internal packages become roots, the application module keeps
// main-only roots, and publicPackages turns the library default off.
func TestEntryPackagesLibraryModulesInWorkspace(t *testing.T) {
	p := project(map[string][]string{
		"example.com/app":              {},
		"example.com/app/orphan":       {},
		"example.com/lib":              {},
		"example.com/lib/strutil":      {},
		"example.com/lib/internal/buf": {},
	})
	p.EntryPkgs["example.com/app"] = true
	p.Module = facts.ModuleInfo{Path: "example.com/app", WorkspaceModules: []facts.ModuleInfo{
		{Path: "example.com/app"}, {Path: "example.com/lib"},
	}}
	g := Build(p)
	cfg := config.Defaults()
	got := strings.Join(g.EntryPackages(cfg), " ")
	if want := "example.com/app example.com/lib example.com/lib/strutil"; got != want {
		t.Errorf("entry packages = %q, want %q", got, want)
	}

	cfg.PublicPackages = []string{"example.com/lib/strutil"}
	got = strings.Join(g.EntryPackages(cfg), " ")
	if want := "example.com/app example.com/lib/strutil"; got != want {
		t.Errorf("with publicPackages set, entry packages = %q, want %q", got, want)
	}
}

func TestLibraryModuleIgnoresNestedAuxiliaryMain(t *testing.T) {
	p := project(map[string][]string{
		"example.com/lib/textutil":               {},
		"example.com/lib/textutil/examples/demo": {"example.com/lib/textutil"},
		"example.com/lib/pkg/foo/tools/gen":      {},
	})
	p.EntryPkgs["example.com/lib/textutil/examples/demo"] = true
	p.EntryPkgs["example.com/lib/pkg/foo/tools/gen"] = true
	for _, ff := range p.Files {
		if p.EntryPkgs[ff.PkgPath] {
			ff.PkgName = "main"
		}
	}
	p.Module = facts.ModuleInfo{Path: "example.com/lib"}
	g := Build(p)
	cfg := config.Defaults()
	libs := g.LibraryModules(cfg)
	if len(libs["example.com/lib"]) != 1 || libs["example.com/lib"][0] != "example.com/lib/textutil" {
		t.Fatalf("nested examples/tools mains must not disable library detection; got libs=%v", libs)
	}
	entries := strings.Join(g.EntryPackages(cfg), " ")
	if !strings.Contains(entries, "example.com/lib/textutil") {
		t.Errorf("expected example.com/lib/textutil in entry packages, got %q", entries)
	}
}
