package fix

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/death1ord/goose/internal/report"
)

func TestBuildClassifiesTargets(t *testing.T) {
	findings := []*report.Finding{
		{Kind: "unused-export", Path: "a.go", Line: 3, Severity: "error",
			Extra:   map[string]any{"symbol": "Foo"},
			Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}}},
		{Kind: "unused-file", Path: "b.go", Severity: "error",
			Actions: []report.Action{{Type: "remove-file", AutoFixable: true}}},
		{Kind: "stale-suppression", Path: "a.go", Line: 9,
			Extra:   map[string]any{"comment": "// goose-ignore-next-line unused-export"},
			Actions: []report.Action{{Type: "remove-suppression", AutoFixable: true}}},
		// Not auto-fixable: skipped.
		{Kind: "unused-dependency", Path: "go.mod",
			Extra:   map[string]any{"package_name": "example.com/nope"},
			Actions: []report.Action{{Type: "remove-dependency", AutoFixable: false}}},
		// Hidden: never planned.
		{Kind: "unused-export", Path: "c.go", Hidden: true, Line: 1,
			Extra:   map[string]any{"symbol": "Hid"},
			Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}}},
	}
	p := Build("/root", findings)
	if p.AutoFixes != 3 {
		t.Errorf("auto-fixes = %d, want 3", p.AutoFixes)
	}
	if p.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", p.Skipped)
	}
	if len(p.ModTidy) != 0 {
		t.Errorf("mod tidy = %v, want none (not auto-fixable)", p.ModTidy)
	}
	if len(p.Files) != 1 || filepath.Base(p.Files[0]) != "b.go" {
		t.Errorf("files = %v, want [b.go]", p.Files)
	}
	if p.Edits != 1 { // a.go gets symbol + suppression edits
		t.Errorf("edits = %d, want 1", p.Edits)
	}
	if len(p.Targets) != 2 {
		t.Fatalf("targets = %d, want 2", len(p.Targets))
	}
	var hasSym, hasSupp bool
	for _, tg := range p.Targets {
		if tg.Symbol == "Foo" && tg.Line == 3 {
			hasSym = true
		}
		if tg.Kind == "stale-suppression" && tg.Line == 9 {
			hasSupp = true
		}
	}
	if !hasSym || !hasSupp {
		t.Errorf("targets missing: %+v", p.Targets)
	}
}

func TestBuildRemovesHiddenMethodsWithTheirType(t *testing.T) {
	fixable := []report.Action{{Type: "remove-dead-code", AutoFixable: true}}
	findings := []*report.Finding{
		{Kind: "unused-type", Path: "api/api.go", Line: 10, Actions: fixable,
			Extra: map[string]any{"symbol": "LegacyRequest"}},
		// The report hides these under the unused type.
		{Kind: "unused-field", Path: "api/api.go", Line: 12, Hidden: true, Actions: fixable,
			Extra: map[string]any{"symbol": "Note", "field": "Note", "struct": "LegacyRequest"}},
		{Kind: "unused-method", Path: "api/valid.go", Line: 3, Hidden: true,
			Extra: map[string]any{"symbol": "Valid", "method": "Valid", "receiver": "LegacyRequest"}},
		// Hidden for another reason, and not a method of a removed type.
		{Kind: "unused-method", Path: "api/conn.go", Line: 3, Hidden: true, Actions: fixable,
			Extra: map[string]any{"symbol": "Close", "method": "Close", "receiver": "Conn"}},
	}
	var got []string
	for _, tg := range Build("/repo", findings).Targets {
		got = append(got, tg.Kind+":"+tg.Symbol)
	}
	if len(got) != 2 || got[0] != "unused-type:LegacyRequest" || got[1] != "unused-method:Valid" {
		t.Errorf("want the type and its method Valid removed together, got %v", got)
	}
}

func TestDropLinesAndCollapse(t *testing.T) {
	src := "package a\n\nfunc Keep() {}\n\nfunc Drop() {}\n\nfunc Keep2() {}\n"
	out := string(dropLines([]byte(src), map[int]bool{5: true}))
	if want := "package a\n\nfunc Keep() {}\n\nfunc Keep2() {}\n"; out != want {
		t.Errorf("dropLines = %q want %q", out, want)
	}
}

func TestApplyRemovesSymbolAndKeepsBuild(t *testing.T) {
	dir := t.TempDir()
	main := `package main

func main() { keep() }

func keep() {}

func drop() {}
`
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	gomod := filepath.Join(dir, "go.mod")
	os.WriteFile(gomod, []byte("module fixt\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-unexported", Path: "main.go", Line: 7,
		Extra:   map[string]any{"symbol": "drop"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK {
		t.Fatalf("build after fix failed: %s", res.BuildErr)
	}
	after, _ := os.ReadFile(file)
	s := string(after)
	if containsStr(s, "drop") {
		t.Errorf("drop() should be gone, file:\n%s", s)
	}
	if !containsStr(s, "keep") || !containsStr(s, "main") {
		t.Errorf("live code damaged:\n%s", s)
	}
}

func TestApplyRollsBackOnBrokenEdit(t *testing.T) {
	dir := t.TempDir()
	// main uses helper; a plan that removes "keep" (actually referenced
	// indirectly via the line we target on purpose to break build).
	main := `package main

func main() { println(keep()) }

func keep() int { return 1 }
`
	file := filepath.Join(dir, "main.go")
	os.WriteFile(file, []byte(main), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixb\n\ngo 1.24\n"), 0o644)

	// Force a target that deletes the line keep() is declared on (line 5),
	// which breaks the build — the rollback contract's whole point.
	plan := &Plan{Root: dir, AutoFixes: 1, Targets: []Target{{
		File: file, Kind: "unused-unexported", Symbol: "keep", Line: 5,
	}}}
	res := plan.Apply(dir)
	if res.BuildOK {
		t.Fatal("expected the build to fail after removing keep()")
	}
	if !res.RolledBack {
		t.Error("expected rollback")
	}
	after, _ := os.ReadFile(file)
	if string(after) != main {
		t.Errorf("file not restored:\n%s", after)
	}
	if !containsStr(res.BuildErr, "undefined: keep") {
		t.Errorf("build error should keep the compiler output, got:\n%s", res.BuildErr)
	}
}

func TestApplyRollsBackEditThatBreaksTests(t *testing.T) {
	dir := t.TempDir()
	// helper is used only by the test, so go build alone passes without it.
	lib := "package lib\n\nfunc helper() int { return 1 }\n"
	file := filepath.Join(dir, "lib.go")
	os.WriteFile(file, []byte(lib), 0o644)
	os.WriteFile(filepath.Join(dir, "lib_test.go"), []byte("package lib\n\nimport \"testing\"\n\nfunc TestHelper(t *testing.T) { _ = helper() }\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixtest\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-unexported", Path: "lib.go", Line: 3,
		Extra:   map[string]any{"symbol": "helper"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if res.BuildOK || !res.RolledBack {
		t.Fatalf("expected the test build to fail and roll back, got buildOK=%v rolledBack=%v", res.BuildOK, res.RolledBack)
	}
	if after, _ := os.ReadFile(file); string(after) != lib {
		t.Errorf("file not restored:\n%s", after)
	}
	if !containsStr(res.BuildErr, "undefined: helper") {
		t.Errorf("build error should name the test compile failure, got:\n%s", res.BuildErr)
	}
}

func TestApplyKeepsEditsThatStillBuild(t *testing.T) {
	dir := t.TempDir()
	mainSrc := "package main\n\nfunc main() { println(keep()) }\n"
	keepSrc := "package main\n\nfunc keep() int { return 1 }\n"
	deadSrc := "package main\n\nfunc live() {}\n\nfunc dead() {}\n"
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o644)
	os.WriteFile(filepath.Join(dir, "keep.go"), []byte(keepSrc), 0o644)
	os.WriteFile(filepath.Join(dir, "dead.go"), []byte(deadSrc), 0o644)
	os.WriteFile(filepath.Join(dir, "main_test.go"), []byte("package main\n\nimport \"testing\"\n\nfunc TestLive(t *testing.T) { live() }\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixkeep\n\ngo 1.24\n"), 0o644)

	// dead() is really unused; keep() is a false positive that breaks the build.
	plan := Build(dir, []*report.Finding{
		{Kind: "unused-unexported", Path: "dead.go", Line: 5,
			Extra:   map[string]any{"symbol": "dead"},
			Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}}},
		{Kind: "unused-unexported", Path: "keep.go", Line: 3,
			Extra:   map[string]any{"symbol": "keep"},
			Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}}},
	})
	res := plan.Apply(dir)
	if !res.BuildOK || res.RolledBack {
		t.Fatalf("expected the good edit to be kept, got buildOK=%v rolledBack=%v err=%s", res.BuildOK, res.RolledBack, res.BuildErr)
	}
	if len(res.Reverted) != 1 || filepath.Base(res.Reverted[0]) != "keep.go" {
		t.Errorf("reverted = %v, want [keep.go]", res.Reverted)
	}
	if res.AutoFixes != 1 || res.Edits != 1 || len(res.Targets) != 1 {
		t.Errorf("expected remaining applied plan counts to exclude reverted keep.go, got autoFixes=%d edits=%d targets=%d",
			res.AutoFixes, res.Edits, len(res.Targets))
	}
	if !containsStr(res.BuildErr, "undefined: keep") {
		t.Errorf("build error should explain the rollback, got:\n%s", res.BuildErr)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "keep.go")); string(after) != keepSrc {
		t.Errorf("keep.go not restored:\n%s", after)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "dead.go"))
	if containsStr(string(after), "dead()") || !containsStr(string(after), "live()") {
		t.Errorf("dead() should be gone and live() kept:\n%s", after)
	}
}

func TestApplyForwardsBuildTagsToVerification(t *testing.T) {
	dir := t.TempDir()
	lib := "package lib\n\nfunc helper() int { return 1 }\n"
	taggedTest := "//go:build integration\n\npackage lib\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) { _ = helper() }\n"
	file := filepath.Join(dir, "lib.go")
	os.WriteFile(file, []byte(lib), 0o644)
	os.WriteFile(filepath.Join(dir, "lib_integration_test.go"), []byte(taggedTest), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixtags\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-unexported", Path: "lib.go", Line: 3,
		Extra:   map[string]any{"symbol": "helper"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	plan.BuildTags = []string{"integration"}
	res := plan.Apply(dir)
	if res.BuildOK || !res.RolledBack {
		t.Fatalf("expected build-tagged test failure to trigger rollback, got buildOK=%v rolledBack=%v", res.BuildOK, res.RolledBack)
	}
	if after, _ := os.ReadFile(file); string(after) != lib {
		t.Errorf("file not restored:\n%s", after)
	}
	if !containsStr(res.BuildErr, "undefined: helper") {
		t.Errorf("build error should name tagged test failure, got:\n%s", res.BuildErr)
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestApplyRemovesUnusedField(t *testing.T) {
	dir := t.TempDir()
	main := `package main

type MyStruct struct {
	KeepA int
	DropMe string
	KeepB bool
}

func main() {
	s := MyStruct{KeepA: 1, KeepB: true}
	println(s.KeepA, s.KeepB)
}
`
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixfield\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-field", Path: "main.go", Line: 5,
		Extra:   map[string]any{"symbol": "DropMe", "struct": "MyStruct"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK {
		t.Fatalf("build after field fix failed: %s", res.BuildErr)
	}
	after, _ := os.ReadFile(file)
	s := string(after)
	if containsStr(s, "DropMe") {
		t.Errorf("DropMe should be gone, file:\n%s", s)
	}
	if !containsStr(s, "KeepA") || !containsStr(s, "KeepB") {
		t.Errorf("sibling fields damaged:\n%s", s)
	}
}

func TestApplySkipsMultiNameField(t *testing.T) {
	dir := t.TempDir()
	main := `package main

type MyStruct struct {
	KeepA, DropB int
}

func main() {
	s := MyStruct{KeepA: 1}
	println(s.KeepA)
}
`
	file := filepath.Join(dir, "main.go")
	os.WriteFile(file, []byte(main), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixmultifield\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-field", Path: "main.go", Line: 4,
		Extra:   map[string]any{"symbol": "DropB", "struct": "MyStruct"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK {
		t.Fatalf("build failed: %s", res.BuildErr)
	}
	after, _ := os.ReadFile(file)
	s := string(after)
	if !containsStr(s, "KeepA, DropB int") {
		t.Errorf("multi-name field declaration should not have been deleted:\n%s", s)
	}
}

func TestAbsorbCommentsDoesNotCrossBlankLines(t *testing.T) {
	dir := t.TempDir()
	main := `package main

// Unrelated header comment that must remain.

// DropFuncDoc comment for DropFunc.
func DropFunc() {}

func main() {}
`
	file := filepath.Join(dir, "main.go")
	os.WriteFile(file, []byte(main), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixcomment\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-unexported", Path: "main.go", Line: 6,
		Extra:   map[string]any{"symbol": "DropFunc"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK {
		t.Fatalf("build failed: %s", res.BuildErr)
	}
	after, _ := os.ReadFile(file)
	s := string(after)
	if containsStr(s, "DropFuncDoc") {
		t.Errorf("direct doc comment should have been absorbed:\n%s", s)
	}
	if !containsStr(s, "Unrelated header comment that must remain.") {
		t.Errorf("unrelated comment across blank line was deleted:\n%s", s)
	}
}

func TestApplySkipsMultiIdentifierVar(t *testing.T) {
	dir := t.TempDir()
	main := `package main

var used, unused = 1, 2

func main() {
	println(used)
}
`
	file := filepath.Join(dir, "main.go")
	os.WriteFile(file, []byte(main), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixmultivar\n\ngo 1.24\n"), 0o644)

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-variable", Path: "main.go", Line: 3,
		Extra:   map[string]any{"symbol": "unused"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK {
		t.Fatalf("build failed: %s", res.BuildErr)
	}
	after, _ := os.ReadFile(file)
	s := string(after)
	if !containsStr(s, "var used, unused = 1, 2") {
		t.Errorf("multi-identifier var should be skipped and preserved intact:\n%s", s)
	}
}

func TestApplyInRootlessGoWork(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.work", "go 1.24\n\nuse (\n\t./modA\n\t./modB\n)\n")
	mustWrite("modA/go.mod", "module example.com/fa\n\ngo 1.24\n\nrequire example.com/fb v0.0.0\nreplace example.com/fb => ../modB\n")
	mustWrite("modB/go.mod", "module example.com/fb\n\ngo 1.24\n")
	mustWrite("modA/main.go", "package main\nimport \"example.com/fb\"\nfunc main() { _ = fb.Live() }\n")
	mustWrite("modB/b.go", "package fb\nfunc Live() int { return 1 }\nfunc DeadInModB() int { return 2 }\n")

	plan := Build(dir, []*report.Finding{{
		Kind: "unused-export", Path: "modB/b.go", Line: 3,
		Extra:   map[string]any{"symbol": "DeadInModB"},
		Actions: []report.Action{{Type: "remove-dead-code", AutoFixable: true}},
	}})
	res := plan.Apply(dir)
	if !res.BuildOK || res.RolledBack {
		t.Fatalf("expected rootless go.work fix to build cleanly, got buildOK=%v rolledBack=%v err=%s", res.BuildOK, res.RolledBack, res.BuildErr)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "modB", "b.go"))
	if containsStr(string(after), "DeadInModB") {
		t.Errorf("DeadInModB should have been removed:\n%s", string(after))
	}
}

func TestBuildModuleCompilesNestedModules(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":           "module example.com/app\n\ngo 1.24\n",
		"main.go":          "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { _ = notify.New() }\n",
		"notify/notify.go": "package notify\n\ntype Client struct{}\n\nfunc New() *Client { return &Client{} }\n",
		"jobs/reminder/go.mod": "module example.com/app/jobs/reminder\n\ngo 1.24\n\n" +
			"require example.com/app v0.0.0\n\nreplace example.com/app => ../..\n",
		// SendReminder was removed from notify; only this nested module notices.
		"jobs/reminder/main.go": "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { _ = notify.New().SendReminder() }\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	t.Setenv("GOWORK", "")
	err := buildModule(dir, nil)
	if err == nil || !containsStr(err.Error(), "SendReminder") {
		t.Fatalf("verification should build jobs/reminder and fail on SendReminder, got %v", err)
	}
}

func TestBuildTypeOwnerSeparatesExternalTestPackage(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"pkg/a.go":             "package pkg\n\ntype Helper struct{}\n",
		"pkg/internal_test.go": "package pkg\n\nfunc (h Helper) InternalM() {}\n",
		"pkg/ext_test.go":      "package pkg_test\n\ntype Helper struct{}\n\nfunc (h Helper) ExtM() {}\n",
	}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fixable := []report.Action{{Type: "remove-dead-code", AutoFixable: true}}
	findings := []*report.Finding{
		{Kind: "unused-type", Path: "pkg/a.go", Line: 3, Actions: fixable,
			Extra: map[string]any{"symbol": "Helper"}},
		{Kind: "unused-method", Path: "pkg/internal_test.go", Line: 3, Hidden: true,
			Extra: map[string]any{"symbol": "InternalM", "method": "InternalM", "receiver": "Helper"}},
		{Kind: "unused-method", Path: "pkg/ext_test.go", Line: 5, Hidden: true,
			Extra: map[string]any{"symbol": "ExtM", "method": "ExtM", "receiver": "Helper"}},
	}
	var got []string
	for _, tg := range Build(dir, findings).Targets {
		got = append(got, tg.Kind+":"+tg.Symbol)
	}
	if len(got) != 2 || got[0] != "unused-type:Helper" || got[1] != "unused-method:InternalM" {
		t.Errorf("want Helper + InternalM only (not pkg_test's ExtM), got %v", got)
	}
}
