package loader_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/death1ord/goose/internal/loader"
	"golang.org/x/tools/go/packages"
)

func TestLoaderProjectMethods(t *testing.T) {
	dir := t.TempDir()
	mod := "module testmod\n\ngo 1.24\n\nrequire (\n\tgithub.com/direct/dep v1.0.0\n\tgithub.com/indirect/dep v1.0.0 // indirect\n)\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}
	src := "package main\n\nfunc main() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := loader.FindModule(dir)
	if err != nil {
		t.Fatalf("FindModule failed: %v", err)
	}
	if m.Path != "testmod" {
		t.Errorf("module path = %q, want testmod", m.Path)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "github.com/direct/dep" {
		t.Errorf("expected only direct dependencies, got %v", m.Requires)
	}

	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}

	pkgs := ld.ProjectPackages()
	if len(pkgs) == 0 {
		t.Errorf("expected at least 1 project package, got 0")
	}

	files := ld.ProjectFiles()
	if len(files) == 0 {
		t.Errorf("expected at least 1 project file, got 0")
	}
}

func TestGoWorkWithoutRootModAndFlags(t *testing.T) {
	ws := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.work", "go 1.24\n\nuse (\n\t./a\n\t./b\n)\n")
	write("a/go.mod", "module example.com/a\n\ngo 1.24\n")
	write("a/a.go", "package a\n\nfunc A() int { return 1 }\n")
	write("a/tag.go", "//go:build customtag\n\npackage a\n\nfunc Tagged() int { return 2 }\n")
	write("b/go.mod", "module example.com/b\n\ngo 1.24\n")
	write("b/b.go", "package b\n\nfunc B() int { return 3 }\n")
	write("extra/go.mod", "module example.com/extra\n\ngo 1.24\n")
	write("extra/extra.go", "package extra\n\nfunc E() int { return 4 }\n")

	m, err := loader.FindModule(ws)
	if err != nil {
		t.Fatalf("FindModule(ws) failed: %v", err)
	}
	if m.WorkFile == "" || len(m.Workspaces) != 2 {
		t.Fatalf("expected WorkFile and 2 Workspaces, got WorkFile=%q Workspaces=%v", m.WorkFile, m.Workspaces)
	}
	if m.Dir == "" {
		t.Fatalf("expected non-empty Dir fallback for go.work root")
	}

	t.Setenv("GOFLAGS", "-tags=customtag")
	ld, err := loader.LoadSyntax(context.Background(), loader.Options{Dir: ws, Tests: false})
	if err != nil {
		t.Fatalf("LoadSyntax failed: %v", err)
	}
	var seenA, seenTag, seenB, seenExtra bool
	for path := range ld.Files {
		base := filepath.Base(path)
		switch base {
		case "a.go":
			seenA = true
		case "tag.go":
			seenTag = true
		case "b.go":
			seenB = true
		case "extra.go":
			seenExtra = true
		}
	}
	if !seenA || !seenTag || !seenB {
		t.Errorf("missing expected workspace/tag files: a=%v tag=%v b=%v", seenA, seenTag, seenB)
	}
	if seenExtra {
		t.Errorf("expected unrelated module extra.go to be skipped outside go.work")
	}

	// Verify full go/packages loader.Load works in rootless go.work without a root go.mod.
	t.Setenv("GOFLAGS", "")
	ldFull, err := loader.Load(context.Background(), loader.Options{Dir: ws, Tests: false})
	if err != nil {
		t.Fatalf("loader.Load on rootless go.work failed: %v", err)
	}
	var fullA, fullB bool
	for path := range ldFull.Files {
		switch filepath.Base(path) {
		case "a.go":
			fullA = true
		case "b.go":
			fullB = true
		}
	}
	if !fullA || !fullB {
		t.Errorf("loader.Load on rootless go.work missing files: a=%v b=%v", fullA, fullB)
	}

	t.Setenv("GOWORK", "off")
	mOff, err := loader.FindModule(filepath.Join(ws, "a"))
	if err != nil {
		t.Fatalf("FindModule with GOWORK=off failed: %v", err)
	}
	if mOff.WorkFile != "" || len(mOff.Workspaces) != 0 {
		t.Errorf("expected GOWORK=off to disable workspace detection, got WorkFile=%q Workspaces=%v", mOff.WorkFile, mOff.Workspaces)
	}
}

func TestLoadTakesDependencyTypesFromExportData(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module testmod\n\ngo 1.24\n",
		"main.go": "package main\n\nimport \"flag\"\n\nfunc main() { flag.Parse() }\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	if len(ld.Pkgs) != 1 || len(ld.Pkgs[0].Syntax) == 0 || ld.Pkgs[0].TypesInfo == nil {
		t.Fatalf("expected one project package with syntax and types info, got %d packages", len(ld.Pkgs))
	}
	var fmtPkg *packages.Package
	packages.Visit(ld.Pkgs, nil, func(p *packages.Package) {
		if p == ld.Pkgs[0] {
			return
		}
		if len(p.Syntax) > 0 {
			t.Errorf("dependency %s was parsed from source", p.PkgPath)
		}
		if p.PkgPath == "fmt" {
			fmtPkg = p
		}
	})
	if fmtPkg == nil {
		t.Fatal("fmt missing from the import closure of flag")
	}
	// fmt is imported only through flag, so its export data was never read.
	if tp := ld.CompleteTypes(fmtPkg); tp == nil || !tp.Complete() || tp.Scope().Lookup("Stringer") == nil {
		t.Errorf("CompleteTypes(fmt) did not load fmt.Stringer")
	}
}

// writeTree lays down files under root for loader tests.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func loadedBases(t *testing.T, dir string) map[string]bool {
	t.Helper()
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir})
	if err != nil {
		t.Fatalf("Load(%s): %v", dir, err)
	}
	out := map[string]bool{}
	for path := range ld.Files {
		out[filepath.Base(path)] = true
	}
	return out
}

func TestNestedModulesThatReplaceTheRootAreLoaded(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod":           "module example.com/app\n\ngo 1.24\n",
		"notify/notify.go": "package notify\n\ntype Client struct{}\n\nfunc (c *Client) SendReminder() error { return nil }\n",
		"jobs/reminder/go.mod": "module example.com/app/jobs/reminder\n\ngo 1.24\n\n" +
			"require example.com/app v0.0.0\n\nreplace example.com/app => ../..\n",
		"jobs/reminder/main.go": "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { _ = new(notify.Client).SendReminder() }\n",
		// A nested module that does not build against the root stays out.
		"tools/go.mod":   "module example.com/tools\n\ngo 1.24\n",
		"tools/tools.go": "package tools\n",
	})
	t.Setenv("GOWORK", "")
	m, err := loader.FindModule(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{root, filepath.Join(root, "jobs", "reminder")}
	if m.WorkFile != "" || len(m.Workspaces) != 2 || m.Workspaces[0] != want[0] || m.Workspaces[1] != want[1] {
		t.Fatalf("Workspaces = %v (WorkFile %q), want %v", m.Workspaces, m.WorkFile, want)
	}
	got := loadedBases(t, root)
	if !got["notify.go"] || !got["main.go"] || got["tools.go"] {
		t.Errorf("Load should cover the root and jobs/reminder only, got %v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); !os.IsNotExist(err) {
		t.Errorf("Load must not leave a go.work in the project: %v", err)
	}

	t.Setenv("GOWORK", "off")
	if m, _ := loader.FindModule(root); len(m.Workspaces) != 0 {
		t.Errorf("GOWORK=off should keep nested modules out, got %v", m.Workspaces)
	}
}

func TestParentWorkspaceLoadsOnlyUseDirsInsideTheRoot(t *testing.T) {
	parent := t.TempDir()
	writeTree(t, parent, map[string]string{
		"go.work":              "go 1.24\n\nuse (\n\t./app\n\t./app/jobs/reminder\n\t./sibling\n)\n",
		"app/go.mod":           "module example.com/app\n\ngo 1.24\n",
		"app/notify/notify.go": "package notify\n\nfunc SendReminder() {}\n",
		"app/jobs/reminder/go.mod": "module example.com/app/jobs/reminder\n\ngo 1.24\n\n" +
			"require example.com/app v0.0.0\n\nreplace example.com/app => ../..\n",
		"app/jobs/reminder/main.go": "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { notify.SendReminder() }\n",
		"sibling/go.mod":            "module example.com/sibling\n\ngo 1.24\n",
		"sibling/lib.go":            "package sibling\n",
	})
	t.Setenv("GOWORK", "")
	got := loadedBases(t, filepath.Join(parent, "app"))
	if !got["notify.go"] || !got["main.go"] || got["lib.go"] {
		t.Errorf("Load should cover app and app/jobs/reminder only, got %v", got)
	}
}
