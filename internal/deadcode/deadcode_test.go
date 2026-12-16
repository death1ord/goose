package deadcode

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/graph"
	"github.com/death1ord/goose/internal/loader"
	"github.com/death1ord/goose/internal/report"
)

// writeModule lays down a small Go module for analyzer integration tests.
func writeModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module fixture\n\ngo 1.24\n",
		"main.go": `package main

import "fixture/lib"

func main() { lib.Run() }
`,
		"main_test.go": `package main

import "testing"

func TestMainProtected(t *testing.T) {}
`,
		"lib/used.go": `package lib

import (
	"encoding/json"

	"fixture/other"
)

type Config struct {
	Name    string ` + "`json:\"name\"`" + `
	Hidden  string
}

func (c Config) MarshalJSON() ([]byte, error) { return nil, nil }

func Run() {
	other.Helper()
	_, _ = json.Marshal(Config{})
}
`,
		"lib/deadcode.go": `package lib

// NeverUsed is exported and referenced nowhere.
func NeverUsed() int { return 0 }

var neverTouched = 5

type Ghost struct{ A int }
`,
		"other/helper.go": `package other

func Helper() int { return 1 }
`,
		"orphan/orphan.go": `package faraway

func Only() int { return 1 }
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runAnalysis(t *testing.T, dir string) (*report.Doc, *Analysis) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	a := &Analysis{Proj: proj, Graph: g, Cfg: cfg}
	res := Run(a)
	doc := report.NewDoc("dead-code")
	doc.Findings = res.Findings
	return doc, a
}

func kindsBySymbol(doc *report.Doc) map[string]string {
	out := map[string]string{}
	for _, f := range doc.Visible() {
		if sym, ok := f.Extra["symbol"].(string); ok {
			out[f.Path+":"+sym] = f.Kind
		}
	}
	return out
}

func TestConsumersNameThePublicAPI(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "svc")
	files := map[string]string{
		"svc/go.mod":  "module example.com/svc\n\ngo 1.24\n",
		"svc/main.go": "package main\n\nimport \"example.com/svc/store\"\n\nfunc main() { store.Open() }\n",
		"svc/store/store.go": `package store

type DB struct{ Name string }

func Open() *DB { return &DB{Name: helper()} }

func helper() string { return "db" }

// Close is called only by the consumer.
func (d *DB) Close() error { return nil }

// Legacy has no callers anywhere.
func Legacy() {}
`,
		// Another checkout of the same module is not a consumer.
		"copy/go.mod":  "module example.com/svc\n\ngo 1.24\n",
		"copy/use.go":  "package main\n\nimport \"example.com/svc/store\"\n\nfunc main() { store.Legacy() }\n",
		"other/go.mod": "module example.com/other\n\ngo 1.24\n",
		"other/use.go": "package main\n\nimport \"example.com/svc/store\"\n\nfunc main() { _ = store.Open().Close() }\n",
	}
	for name, body := range files {
		full := filepath.Join(parent, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	run := func(cfg *config.Config) (unused, notes []string) {
		ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
		if err != nil {
			t.Fatal(err)
		}
		proj := facts.Build(ld)
		res := Run(&Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg})
		for _, f := range res.Findings {
			if !f.Hidden && strings.HasPrefix(f.Kind, "unused-") {
				sym, _ := f.Extra["symbol"].(string)
				unused = append(unused, f.Kind+":"+sym)
			}
		}
		for _, d := range res.Diags {
			notes = append(notes, d.Kind+": "+d.Message)
		}
		return unused, notes
	}
	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Polyrepo = true
	unused, notes := run(cfg)
	if len(unused) != 0 {
		t.Fatalf("--polyrepo alone keeps the whole store package, got %v", unused)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "library-module: --polyrepo treats every non-internal package") {
		t.Errorf("the note should say what --polyrepo did, not that main is missing: %v", notes)
	}
	cfg.Consumers = []string{"../*"}
	if unused, _ := run(cfg); len(unused) != 1 || unused[0] != "unused-export:Legacy" {
		t.Errorf("with consumers, only Legacy should be unused, got %v", unused)
	}
}

func TestEndToEndDeadCodeFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := writeModule(t)
	doc, _ := runAnalysis(t, dir)
	kinds := kindsBySymbol(doc)

	// The never-used export, var, and type are found.
	for _, want := range []struct{ path, sym, kind string }{
		{"lib/deadcode.go", "NeverUsed", "unused-export"},
		{"lib/deadcode.go", "neverTouched", "unused-variable"},
		{"lib/deadcode.go", "Ghost", "unused-type"},
	} {
		if got := kinds[want.path+":"+want.sym]; got != want.kind {
			t.Errorf("%s.%s = %q, want %q. All: %v", want.path, want.sym, got, want.kind, kinds)
		}
	}

	// The unreached package is an unused file.
	var orphanReported bool
	for _, f := range doc.Visible() {
		if f.Kind == "unused-file" && f.Path == "orphan/orphan.go" {
			orphanReported = true
		}
	}
	if !orphanReported {
		t.Error("orphan/orphan.go should be reported as an unused file")
	}

	// False-positive guards.
	for _, keep := range []string{
		"lib/used.go:Config",      // marshalled via json.Marshal
		"lib/used.go:Name",        // json tag credit (fields of reflected type)
		"lib/used.go:MarshalJSON", // stdlib interface satisfaction
		"lib/used.go:Run",         // entry-reachable
		"other/helper.go:Helper",  // used by lib
		"main.go:main",            // entry point
	} {
		if _, bad := kinds[keep]; bad {
			t.Errorf("false positive: %s reported as dead (%s)", keep, kinds[keep])
		}
	}
	t.Logf("total issues: %d", doc.TotalIssues())

	// Baseline round trip: everything current becomes exempt next run.
	data, _ := json.MarshalIndent(Baseline{Kind: "dead-code", Entries: map[string]int{}}, "", " ")
	_ = data
	blPath := filepath.Join(dir, "bl.json")
	if err := SaveBaseline(blPath, doc.Findings, "test"); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(blPath)
	if err != nil {
		t.Fatal(err)
	}
	kept, st := ApplyBaseline(doc.Findings, b)
	if visible := (&report.Doc{Findings: kept}).Visible(); len(visible) != 0 {
		t.Errorf("baseline should cover every current finding, %d remain", len(visible))
	}
	if st.MatchedEntries == 0 {
		t.Error("baseline should match entries")
	}
}

func TestUnusedFileSuppressedByGooseIgnoreFile(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := writeModule(t)
	// Add a file-level suppression to the orphan package.
	target := filepath.Join(dir, "orphan", "orphan.go")
	body, _ := os.ReadFile(target)
	os.WriteFile(target, []byte("// goose-ignore-file unused-file\n"+string(body)), 0o644)
	doc, _ := runAnalysis(t, dir)
	for _, f := range doc.Visible() {
		if f.Kind == "unused-file" && f.Path == "orphan/orphan.go" {
			t.Error("goose-ignore-file should suppress the unused-file finding")
		}
	}
	// Every suppression must be marked used: no stale-suppression findings
	// for it.
	for _, f := range doc.Visible() {
		if f.Kind == "stale-suppression" && f.Path == "orphan/orphan.go" {
			t.Error("the used suppression must not be stale")
		}
	}
}

func TestNestedModuleUsesKeepRootSymbols(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.24\n",
		"main.go": "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { _ = notify.New().SendWelcome() }\n",
		"notify/notify.go": `package notify

type Client struct{}

func New() *Client { return &Client{} }

func (c *Client) SendWelcome() error { return nil }

func (c *Client) SendReminder() error { return nil }

func (c *Client) SendNever() error { return nil }
`,
		"jobs/reminder/go.mod": "module example.com/app/jobs/reminder\n\ngo 1.24\n\n" +
			"require example.com/app v0.0.0\n\nreplace example.com/app => ../..\n",
		"jobs/reminder/main.go": "package main\n\nimport \"example.com/app/notify\"\n\nfunc main() { _ = notify.New().SendReminder() }\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	t.Setenv("GOWORK", "")
	doc, _ := runAnalysis(t, dir)
	var unused []string
	for _, f := range doc.Visible() {
		if f.Kind == "unused-method" {
			sym, _ := f.Extra["symbol"].(string)
			unused = append(unused, sym)
		}
	}
	if len(unused) != 1 || !strings.Contains(unused[0], "SendNever") {
		t.Errorf("want only SendNever unused; jobs/reminder uses SendReminder. Got %v", unused)
	}
}

func TestDeprecatedExportsInUse(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

import "testmod/pkg"

func main() {
	pkg.OldFunc()
}
`,
		"pkg/old.go": `package pkg

// OldFunc is deprecated.
// Deprecated: use NewFunc instead.
func OldFunc() {}

func NewFunc() {}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Rules["deprecated-exports-in-use"] = string(config.Warn)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	a := &Analysis{Proj: proj, Graph: g, Cfg: cfg}
	res := Run(a)

	var found bool
	for _, f := range res.Findings {
		if f.Kind == "deprecated-export-in-use" && f.Rule == "deprecated-exports-in-use" {
			if sym, _ := f.Extra["symbol"].(string); sym == "OldFunc" {
				found = true
				if f.Severity != config.Warn {
					t.Errorf("got severity %s, want %s", f.Severity, config.Warn)
				}
			}
		}
	}
	if !found {
		t.Errorf("expected deprecated-export-in-use finding for OldFunc, got findings: %+v", res.Findings)
	}
}

func TestPrivateTypeLeaks(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

type secretType struct{ val int }

func PublicLeak() secretType {
	return secretType{val: 42}
}

func main() {
	PublicLeak()
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Rules["private-type-leaks"] = string(config.Error)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	a := &Analysis{Proj: proj, Graph: g, Cfg: cfg}
	res := Run(a)

	var found bool
	for _, f := range res.Findings {
		if f.Kind == "private-type-leak" && f.Rule == "private-type-leaks" {
			if sym, _ := f.Extra["symbol"].(string); sym == "PublicLeak" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("expected private-type-leak finding for PublicLeak, got findings: %+v", res.Findings)
	}
}

func TestMembersOfUnusedTypeAreCascadeHidden(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/double\n\ngo 1.24\n",
		"main.go": "package main\n\nimport \"example.com/double/api\"\n\nfunc main() { api.Create(api.CreateRequest{Name: \"a\"}) }\n",
		"api/api.go": `package api

type CreateRequest struct {
	Name string
}

func Create(r CreateRequest) { _ = r.Name }

// LegacyRequest is never used.
type LegacyRequest struct {
	ID   string
	Note string
}

func (r LegacyRequest) Valid() bool { return r.ID != "" }
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	members := func(fs []*report.Finding) (visible, hidden []string) {
		for _, f := range fs {
			if f.Kind != "unused-type" && f.Kind != "unused-field" && f.Kind != "unused-method" {
				continue
			}
			sym, _ := f.Extra["symbol"].(string)
			if f.Hidden {
				hidden = append(hidden, sym)
			} else {
				visible = append(visible, sym)
			}
		}
		return visible, hidden
	}
	doc, a := runAnalysis(t, dir)
	visible, hidden := members(doc.Findings)
	if len(visible) != 1 || !strings.Contains(visible[0], "LegacyRequest") || len(hidden) != 2 {
		t.Errorf("want LegacyRequest shown and Note, Valid hidden; shown %v, hidden %v", visible, hidden)
	}
	a.Opts.ShowCascade = true
	if visible, _ := members(Run(a).Findings); len(visible) != 3 {
		t.Errorf("--show-cascade should show the type and both members, got %v", visible)
	}
}

func TestUnusedTestDependencyInProductionMode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module testmod

go 1.24

require github.com/direct/dep v1.0.0

replace github.com/direct/dep => ./dep
`,
		"main.go": `package main

func main() {}
`,
		"main_test.go": `package main

import (
	"testing"

	_ "github.com/direct/dep"
)

func TestSomething(t *testing.T) {}
`,
		"dep/dep.go": `package dep

func Helper() {}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)

	// Non-production analysis should NOT report unused-test-dependency.
	aNonProd := &Analysis{Proj: proj, Graph: g, Cfg: cfg, Opts: Options{Production: false}}
	resNonProd := Run(aNonProd)
	for _, f := range resNonProd.Findings {
		if f.Kind == "unused-test-dependency" {
			t.Errorf("did not expect unused-test-dependency in non-production mode, got: %+v", f)
		}
	}

	// Default production mode should NOT report unused-test-dependency (Go's go.mod has no devDependencies).
	aProdDefault := &Analysis{Proj: proj, Graph: g, Cfg: cfg, Opts: Options{Production: true}}
	resProdDefault := Run(aProdDefault)
	for _, f := range resProdDefault.Findings {
		if f.Kind == "unused-test-dependency" || f.Kind == "unused-dependency" {
			t.Errorf("did not expect %s for test-only dep under default production mode, got: %+v", f.Kind, f)
		}
	}

	// Opt-in production analysis MUST report unused-test-dependency when enabled.
	cfgOpt := config.Defaults()
	cfgOpt.Root = dir
	cfgOpt.Rules["unused-test-dependencies"] = string(config.Warn)
	aProd := &Analysis{Proj: proj, Graph: g, Cfg: cfgOpt, Opts: Options{Production: true}}
	resProd := Run(aProd)
	var found bool
	for _, f := range resProd.Findings {
		if f.Kind == "unused-test-dependency" && f.Rule == "unused-test-dependencies" {
			if pkg, _ := f.Extra["package_name"].(string); pkg == "github.com/direct/dep" {
				found = true
				if f.Severity != config.Warn {
					t.Errorf("got severity %s, want %s", f.Severity, config.Warn)
				}
			}
		}
	}
	if !found {
		t.Errorf("expected unused-test-dependency finding for github.com/direct/dep in production mode, got findings: %+v", resProd.Findings)
	}
}

func TestPackageUsedOnlyByOwnTests(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module fixture\n\ngo 1.24\n",
		"main.go": `package main

func main() {}
`,
		"e2e/fixture.go": `package e2e

func newFixture() map[string]int { return map[string]int{"a": 1} }
`,
		"e2e/e2e_test.go": `package e2e

import (
	"testing"

	"fixture/seed"
)

func TestFixture(t *testing.T) {
	if newFixture()["a"] != seed.One() {
		t.Fatal("bad fixture")
	}
}
`,
		"seed/seed.go": `package seed

func One() int { return 1 }
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	unusedFiles := func(production bool) map[string]bool {
		out := map[string]bool{}
		for _, f := range Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg, Opts: Options{Production: production}}).Findings {
			if f.Kind == "unused-file" {
				out[f.Path] = true
			}
		}
		return out
	}

	// go test runs e2e, so its tests keep e2e and what they import alive.
	if got := unusedFiles(false); got["e2e/fixture.go"] || got["seed/seed.go"] {
		t.Errorf("packages used by e2e's own tests reported as unused files: %v", got)
	}
	// Production mode drops tests: both packages are unreachable.
	if got := unusedFiles(true); !got["e2e/fixture.go"] || !got["seed/seed.go"] {
		t.Errorf("production mode must report e2e and seed as unused files, got %v", got)
	}
}

func TestReplaceDirectivesAreNotRequirements(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module testmod

go 1.24

require example.com/local v0.0.0

require example.com/pinned v1.0.0 // indirect

// Pin a transitive dependency.
replace example.com/pinned => example.com/pinned v1.0.1

replace example.com/local => ./local
`,
		"main.go": `package main

func main() {}
`,
		"local/go.mod":   "module example.com/local\n\ngo 1.24\n",
		"local/local.go": "package local\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	doc, _ := runAnalysis(t, dir)
	var local *report.Finding
	for _, f := range doc.Findings {
		switch f.Extra["package_name"] {
		case "example.com/pinned":
			t.Errorf("replace of an indirect dependency reported as %s", f.Kind)
		case "example.com/local":
			local = f
		}
	}
	if local == nil || local.Kind != "unused-dependency" {
		t.Fatalf("expected unused-dependency for example.com/local, got %+v", local)
	}
	for _, act := range local.Actions {
		if act.AutoFixable {
			t.Errorf("auto-fix offered for a replaced module: %+v", act)
		}
	}
}

func TestGormV1HooksAreCalledByName(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n\nrequire github.com/jinzhu/gorm v1.9.16\n\nreplace github.com/jinzhu/gorm => ./gorm\n",
		// A stand-in for gorm v1, which finds hooks with reflect.Value.MethodByName.
		"gorm/go.mod": "module github.com/jinzhu/gorm\n\ngo 1.24\n",
		"gorm/gorm.go": `package gorm

type DB struct{}

type Scope struct{}

func Open(dialect string) (*DB, error) { return &DB{}, nil }

func (db *DB) Create(value interface{}) *DB { return db }
`,
		"models/user.go": `package models

import "github.com/jinzhu/gorm"

type User struct{ Name string }

func (u *User) BeforeCreate(scope *gorm.Scope) error { return nil }

func (u *User) AfterFind() {}

func (u *User) BeforeCreated() error { return nil }
`,
		"main.go": `package main

import (
	"github.com/jinzhu/gorm"

	"testmod/models"
)

func main() {
	db, _ := gorm.Open("postgres")
	db.Create(&models.User{Name: "a"})
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	doc, _ := runAnalysis(t, dir)
	var unused []string
	for _, f := range doc.Visible() {
		if f.Kind == "unused-method" {
			sym, _ := f.Extra["symbol"].(string)
			unused = append(unused, sym)
		}
	}
	// BeforeCreated is not a hook name, so only it stays unused.
	if len(unused) != 1 || !strings.Contains(unused[0], "BeforeCreated") {
		t.Errorf("want only BeforeCreated unused, got %v", unused)
	}
}

func TestTagExcludedImportsKeepDependencies(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module testmod

go 1.24

require (
	example.com/assert v0.0.0
	example.com/gen v0.0.0
)

replace example.com/assert => ./assert

replace example.com/gen => ./gen
`,
		"main.go": "package main\n\nfunc main() {}\n",
		// Excluded by default tags; go mod tidy still keeps its import.
		"integration_test.go": `//go:build integration

package main

import (
	"testing"

	"example.com/assert"
)

func TestIntegration(t *testing.T) { assert.True(true) }
`,
		// go mod tidy ignores //go:build ignore files.
		"tool.go":          "//go:build ignore\n\npackage main\n\nimport _ \"example.com/gen\"\n",
		"assert/go.mod":    "module example.com/assert\n\ngo 1.24\n",
		"assert/assert.go": "package assert\n\nfunc True(b bool) bool { return b }\n",
		"gen/go.mod":       "module example.com/gen\n\ngo 1.24\n",
		"gen/gen.go":       "package gen\n",
		// A nested module's imports are its own, not the root's.
		"gen/gen_test.go": "package gen_test\n\nimport _ \"example.com/gen\"\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	doc, _ := runAnalysis(t, dir)
	unused := map[string]bool{}
	for _, f := range doc.Findings {
		if f.Kind == "unused-dependency" {
			unused[f.Extra["package_name"].(string)] = true
		}
	}
	if unused["example.com/assert"] {
		t.Errorf("dependency imported only from a build-tagged file reported unused")
	}
	if !unused["example.com/gen"] {
		t.Errorf("dependency imported only from //go:build ignore or a nested module not reported unused: %v", unused)
	}
}

func TestTransitiveCallGraphDeadCycles(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

func main() {
	liveCycleA(2)
}

func liveCycleA(n int) int {
	if n <= 0 {
		return 0
	}
	return liveCycleB(n - 1)
}

func liveCycleB(n int) int {
	return liveCycleA(n - 1)
}

func deadCycleA(n int) int {
	if n <= 0 {
		return 0
	}
	return deadCycleB(n - 1)
}

func deadCycleB(n int) int {
	return deadCycleA(n - 1)
}

func deadChainCaller() int {
	return deadChainCallee()
}

func deadChainCallee() int {
	return 42
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	doc, _ := runAnalysis(t, dir)
	kinds := kindsBySymbol(doc)

	for _, wantDead := range []string{"deadCycleA", "deadCycleB", "deadChainCaller", "deadChainCallee"} {
		if got := kinds["main.go:"+wantDead]; got != "unused-unexported" {
			t.Errorf("expected %s to be reported as unused-unexported, got %q (all: %v)", wantDead, got, kinds)
		}
	}
	for _, wantLive := range []string{"main", "liveCycleA", "liveCycleB"} {
		if got, bad := kinds["main.go:"+wantLive]; bad {
			t.Errorf("false positive: %s reported as %s", wantLive, got)
		}
	}
}

func TestCompilerDirectivesAndBuildTags(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

func main() {}

//export cgoExportedHook
func cgoExportedHook() int {
	return 1
}

//go:linkname runtimeLinkedHelper testmod.runtimeLinkedHelper
func runtimeLinkedHelper() int {
	return 2
}

func platformSpecificHelper() int {
	return 3
}

func genuinelyUnusedHelper() int {
	return 4
}
`,
		"platform_other.go": `//go:build never_active_platform_tag

package main

func init() {
	_ = platformSpecificHelper()
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	doc, _ := runAnalysis(t, dir)
	kinds := kindsBySymbol(doc)

	for _, keep := range []string{"cgoExportedHook", "runtimeLinkedHelper", "platformSpecificHelper"} {
		if got, bad := kinds["main.go:"+keep]; bad {
			t.Errorf("expected %s to be credited and kept alive, got %q", keep, got)
		}
	}
	if got := kinds["main.go:genuinelyUnusedHelper"]; got != "unused-unexported" {
		t.Errorf("expected genuinelyUnusedHelper to be unused-unexported, got %q", got)
	}
}

// A directory with a package and its external test package: the uses in a
// tag-excluded external test go to the right package on every run.
func TestInactiveExternalTestCreditsBothPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module testmod\n\ngo 1.24\n",
		"main.go": "package main\n\nimport \"testmod/store\"\n\nfunc main() { _ = store.New().Get() }\n",
		"store/store.go": `package store

type S struct{ x int }

func New() *S { return &S{} }

func (s *S) Get() int { return s.x }

// SetX is called only by the integration test.
func (s *S) SetX(v int) { s.x = v }

func (s *S) Reset() { s.x = 0 }

// Version is called only by the dot-import test.
func Version() string { return "1" }
`,
		"store/new_test.go": `package store_test

import (
	"testing"

	"testmod/store"
)

func TestNew(t *testing.T) { _ = store.New() }

// newFixture is called only by the integration test.
func newFixture() *store.S { return store.New() }
`,
		"store/set_integration_test.go": `//go:build integration

package store_test

import "testing"

func TestSet(t *testing.T) {
	s := newFixture()
	s.SetX(1)
}
`,
		"store/dot_integration_test.go": `//go:build integration

package store_test

import (
	"testing"

	. "testmod/store"
)

func TestVersion(t *testing.T) { _ = Version() }
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	doc, _ := runAnalysis(t, dir)
	kinds := kindsBySymbol(doc)
	for _, keep := range []string{"store/store.go:SetX", "store/new_test.go:newFixture", "store/store.go:Version"} {
		if got, bad := kinds[keep]; bad {
			t.Errorf("%s is used by the integration test, got %q", keep, got)
		}
	}
	if got := kinds["store/store.go:Reset"]; got != "unused-method" {
		t.Errorf("Reset has no callers and should be unused-method, got %q", got)
	}
}

func TestGoSpecificDeadCodeAndAPIRules(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

import "testmod/lib"

var writeOnlyGlobal int
var readAndWrittenGlobal int

type PaddedStruct struct {
	flagA bool
	big   int64
	flagB bool
}

type Store interface {
	Get() int
	UnusedIfaceMethod() error
}

type memStore struct {
	readField      int
	writeOnlyField int
}

func (m *memStore) Get() int                { return m.readField }
func (m *memStore) UnusedIfaceMethod() error { return nil }
func (m *memStore) UnusedRecvMethod() int    { return 99 }

func computeWithUnusedParam(used int, unusedParam string) int {
	return used + 1
}

func main() {
	writeOnlyGlobal = 10
	readAndWrittenGlobal = 20
	s := &memStore{readField: readAndWrittenGlobal, writeOnlyField: 5}
	s.writeOnlyField = 6
	var st Store = s
	_ = st.Get()
	_ = s.UnusedRecvMethod()
	_ = computeWithUnusedParam(1, "ignored")
	p := PaddedStruct{flagA: true, big: 100, flagB: false}
	if p.flagA && p.flagB && p.big > 0 {
		lib.PublicEntry()
	}
}
`,
		"lib/lib.go": `package lib

func PublicEntry() int {
	return OnlySamePkgExport()
}

func OnlySamePkgExport() int {
	return 7
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	for _, r := range []string{
		"write-only-fields",
		"write-only-variables",
		"can-be-unexported",
		"unused-interface-methods",
		"unused-parameters",
		"unused-receivers",
		"struct-padding",
	} {
		cfg.Rules[r] = string(config.Warn)
	}

	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	a := &Analysis{Proj: proj, Graph: g, Cfg: cfg}
	res := Run(a)

	gotByKindSym := map[string]bool{}
	for _, f := range res.Findings {
		sym, _ := f.Extra["symbol"].(string)
		gotByKindSym[f.Kind+":"+sym] = true
	}

	for _, want := range []string{
		"write-only-field:writeOnlyField",
		"write-only-variable:writeOnlyGlobal",
		"can-be-unexported:OnlySamePkgExport",
		"unused-interface-method:UnusedIfaceMethod",
		"unused-parameter:unusedParam",
		"unused-receiver:m",
		"struct-padding:PaddedStruct",
	} {
		if !gotByKindSym[want] {
			t.Errorf("missing expected finding %s; got: %v", want, gotByKindSym)
		}
	}

	for _, notWant := range []string{
		"write-only-field:readField",
		"write-only-variable:readAndWrittenGlobal",
		"can-be-unexported:PublicEntry",
		"unused-interface-method:Get",
		"unused-parameter:used",
	} {
		if gotByKindSym[notWant] {
			t.Errorf("unexpected false positive %s", notWant)
		}
	}
}

func TestGoRuntimeHazardAndSecurityRules(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"os/exec"
	"sync"
)

const hardcodedToken = "ghp_1234567890abcdefghijklmnopqrstuv"

type myCustomErr struct{}

func (*myCustomErr) Error() string { return "boom" }

func returnsTypedNilError() error {
	var p *myCustomErr
	return p
}

func leaksContext(parent context.Context) {
	ctx, _ := context.WithCancel(parent)
	_ = ctx
}

func defersInLoop(items []string) {
	for _, it := range items {
		f, err := os.Open(it)
		if err == nil {
			defer f.Close()
		}
	}
}

func leaksHTTPBody(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	_ = resp.StatusCode
	return nil
}

type lockBox struct {
	mu sync.Mutex
}

func (b lockBox) copyReceiver() {}

func dangerousExec(userArg string) {
	_ = exec.Command("sh", "-c", userArg)
	_ = &tls.Config{InsecureSkipVerify: true}
}

func checkFlag() bool {
	return os.Getenv("FEATURE_BETA_MODE") == "1"
}

func main() {
	_ = hardcodedToken
	_ = returnsTypedNilError()
	leaksContext(context.Background())
	defersInLoop(nil)
	_ = leaksHTTPBody("http://example.com")
	var lb lockBox
	lb.copyReceiver()
	dangerousExec("echo hi")
	_ = checkFlag()
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Rules["security-sink"] = string(config.Warn)
	cfg.Rules["secrets-in-code"] = string(config.Warn)
	cfg.Rules["feature-flags"] = string(config.Warn)

	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	a := &Analysis{Proj: proj, Graph: g, Cfg: cfg}
	res := Run(a)

	gotKinds := map[string]int{}
	for _, f := range res.Findings {
		gotKinds[f.Kind]++
	}

	for _, wantKind := range []string{
		"nil-error-interface",
		"context-leak",
		"defer-in-loop",
		"unclosed-body",
		"copylocks",
		"security-sink",
		"secret-in-code",
		"feature-flag",
	} {
		if gotKinds[wantKind] == 0 {
			t.Errorf("expected finding of kind %q, got counts: %v", wantKind, gotKinds)
		}
	}
}

func TestConditionalNilErrStaleFlagsAndLineFreeIDs(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("deps/td/go.mod", "module example.com/td\n\ngo 1.24\n")
	write("deps/td/td.go", "package td\n\nfunc Check() {}\n")
	write("go.mod", "module example.com/reg\n\ngo 1.24\n\nrequire example.com/td v0.0.0\n\nreplace example.com/td => ./deps/td\n")
	src := `package main

import (
	"context"
	"os"
)

type customErr struct{}

func (e *customErr) Error() string { return "err" }

func badConditionalNil(flag bool) error {
	var p *customErr
	if flag {
		p = &customErr{}
	}
	return p
}

func goodGuardedNil(flag bool) error {
	var p *customErr
	if flag {
		p = &customErr{}
	}
	if p == nil {
		return nil
	}
	return p
}

func leakCtx(parent context.Context) context.Context {
	ctx, _ := context.WithCancel(parent)
	return ctx
}

func IsEnabled(name string) bool { return name != "" }

func main() {
	_ = badConditionalNil(true)
	_ = goodGuardedNil(true)
	_ = leakCtx(context.Background())
	_ = os.Getenv("FEATURE_LIVE")
	_ = IsEnabled("legacy_checkout")
}
`
	write("main.go", src)
	write("main_test.go", "package main\n\nimport (\n\t\"testing\"\n\t\"example.com/td\"\n)\n\nfunc TestDep(t *testing.T) { td.Check() }\n")

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Rules["feature-flags"] = string(config.Warn)
	cfg.Rules["stale-feature-flags"] = string(config.Warn)
	cfg.Rules["unused-test-dependencies"] = string(config.Warn)
	cfg.Flags.Stale = []string{"legacy_*"}

	runOnce := func(tests bool) *Result {
		ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: tests})
		if err != nil {
			t.Fatal(err)
		}
		proj := facts.Build(ld)
		g := graph.Build(proj)
		return Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg, Opts: Options{Production: !tests}})
	}

	res1 := runOnce(true)
	var nilErrs, staleFlags, liveFlags []string
	var leakID1 string
	for _, f := range res1.Findings {
		switch f.Kind {
		case "nil-error-interface":
			nilErrs = append(nilErrs, f.Extra["symbol"].(string))
		case "stale-feature-flag":
			staleFlags = append(staleFlags, f.Extra["flag"].(string))
		case "feature-flag":
			liveFlags = append(liveFlags, f.Extra["flag"].(string))
		case "context-leak":
			leakID1 = f.ID
		}
	}
	if len(nilErrs) != 1 || nilErrs[0] != "badConditionalNil" {
		t.Errorf("expected only badConditionalNil for nil-error-interface, got %v", nilErrs)
	}
	if len(staleFlags) != 1 || staleFlags[0] != "legacy_checkout" {
		t.Errorf("expected stale-feature-flag legacy_checkout, got %v", staleFlags)
	}
	if len(liveFlags) != 1 || liveFlags[0] != "FEATURE_LIVE" {
		t.Errorf("expected live feature-flag FEATURE_LIVE, got %v", liveFlags)
	}

	// Shift lines by +5 and verify context-leak finding_id remains identical.
	write("main.go", strings.Replace(src, "package main\n", "package main\n\n\n\n\n\n", 1))
	res2 := runOnce(true)
	var leakID2 string
	for _, f := range res2.Findings {
		if f.Kind == "context-leak" {
			leakID2 = f.ID
		}
	}
	if leakID1 == "" || leakID1 != leakID2 {
		t.Errorf("expected line-free context-leak finding_id to survive line shift: %q vs %q", leakID1, leakID2)
	}

	// Production mode (Tests: false) must still classify test-only dep as unused-test-dependency.
	resProd := runOnce(false)
	foundTestDep := false
	for _, f := range resProd.Findings {
		if f.Kind == "unused-test-dependency" && f.Extra["package_name"] == "example.com/td" {
			foundTestDep = true
		}
		if f.Kind == "unused-dependency" && f.Extra["package_name"] == "example.com/td" {
			t.Errorf("test-only dependency misclassified as unused-dependency under --production")
		}
	}
	if !foundTestDep {
		t.Errorf("expected unused-test-dependency for example.com/td under production mode")
	}
}

func TestSuppressionVariantsAndCrossEngineSafety(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

import "testmod/lib"

func main() {
	lib.Used()
}
`,
		"lib/lib.go": `package lib

func Used() {}

// goose-ignore-next-line unused-export,unused-unexported -- comma separated multi rule
func SupComma() {}

// goose-ignore-next-line -- bare wildcard with reason
func SupBare() {}

// goose-ignore-next-line * -- star wildcard with reason
func SupStar() {}

// goose-ignore-next-line unused-exports -- plural alias
func SupPlural() {}

// goose-ignore-next-line boundary-violation -- owned by architecture engine
func ArchSuppressed() {}

func StillDead() {}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Rules["require-suppression-reason"] = string(config.Warn)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg})

	var deadSyms []string
	for _, f := range res.Findings {
		switch f.Kind {
		case "unused-export", "unused-unexported":
			sym, _ := f.Extra["symbol"].(string)
			deadSyms = append(deadSyms, sym)
		case "stale-suppression":
			t.Errorf("unexpected stale-suppression at line %d: %v", f.Line, f.Extra)
		case "missing-suppression-reason":
			t.Errorf("unexpected missing-suppression-reason at line %d: %v", f.Line, f.Extra)
		}
	}
	// ArchSuppressed (boundary-violation only) and StillDead should be the only dead exports.
	want := map[string]bool{"ArchSuppressed": true, "StillDead": true}
	got := map[string]bool{}
	for _, s := range deadSyms {
		got[s] = true
	}
	if len(got) != len(want) || !got["ArchSuppressed"] || !got["StillDead"] {
		t.Errorf("expected dead symbols %v, got %v", want, deadSyms)
	}
}

func TestGeneratedFilesAndExcludedJSONTags(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"main.go": `package main

import (
	"fmt"
	"testmod/pkg"
)

func main() {
	fmt.Println(pkg.UsePayload([]byte("{}")))
	pkg.GenCaller()
}
`,
		"pkg/gen_pb.go": `// Code generated by protoc-gen-go. DO NOT EDIT.
package pkg

func GenCaller() {
	HandWrittenHelper()
}

func GenDeadExport() {}

type GenDeadStruct struct {
	GenDeadField int
}
`,
		"pkg/pkg.go": `package pkg

import "encoding/json"

func HandWrittenHelper() {}

type Payload struct {
	UserID      string ` + "`json:\"user_id\"`" + `
	DefaultName string
	Secret      string ` + "`json:\"-\"`" + `
	DualTag     string ` + "`json:\"-\" db:\"dual_tag\"`" + `
}

func UsePayload(raw []byte) Payload {
	var p Payload
	_ = json.Unmarshal(raw, &p)
	return p
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg})

	var foundSecret bool
	for _, f := range res.Findings {
		sym, _ := f.Extra["symbol"].(string)
		if f.Path == "pkg/gen_pb.go" {
			t.Errorf("unexpected finding in generated file: %+v", f)
		}
		if sym == "HandWrittenHelper" {
			t.Errorf("HandWrittenHelper called from generated file should remain live: %+v", f)
		}
		if sym == "UserID" || sym == "DefaultName" || sym == "DualTag" {
			t.Errorf("serialized field %q should remain live: %+v", sym, f)
		}
		if f.Kind == "unused-field" && sym == "Secret" {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Errorf("expected unused-field for json:\"-\" field Secret, got findings: %+v", res.Findings)
	}
}

func TestGenericInterfaceSatisfaction(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"pkg/store.go": `package pkg

type Store[K comparable, V any] interface {
	Get(k K) (V, bool)
	Put(k K, v V)
}

type MemStore[K comparable, V any] struct {
	m map[K]V
}

func NewMemStore[K comparable, V any]() *MemStore[K, V] {
	return &MemStore[K, V]{m: map[K]V{}}
}

func (s *MemStore[K, V]) Get(k K) (V, bool) { v, ok := s.m[k]; return v, ok }
func (s *MemStore[K, V]) Put(k K, v V)      { s.m[k] = v }
func (s *MemStore[K, V]) NeverUsed()        {}

func Exercise(v any) {
	if st, ok := v.(Store[string, int]); ok {
		st.Put("a", 1)
		_, _ = st.Get("a")
	}
}
`,
		"main.go": `package main

import "testmod/pkg"

func main() {
	pkg.Exercise(pkg.NewMemStore[string, int]())
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg})

	var unusedMethods []string
	for _, f := range res.Findings {
		if f.Kind == "unused-method" {
			sym, _ := f.Extra["symbol"].(string)
			unusedMethods = append(unusedMethods, sym)
		}
	}
	if len(unusedMethods) != 1 || unusedMethods[0] != "NeverUsed" {
		t.Errorf("expected only NeverUsed as unused-method for generic interface implementor, got %v", unusedMethods)
	}
}

func TestIgnoreExportsAndPublicPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":        "module testmod\n\ngo 1.24\n",
		"main.go":       "package main\nimport \"testmod/pkg\"\nfunc main() { pkg.Live() }\n",
		"pkg/lib.go":    "package pkg\nfunc Live() {}\nfunc IgnoredExport() {}\nfunc DeadExport() {}\n",
		"pubapi/api.go": "package pubapi\nfunc PublicExport() {}\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Root = dir
	cfg.IgnoreExports = []config.IgnoreExport{{File: "pkg/lib.go", Exports: []string{"IgnoredExport"}}}
	cfg.PublicPackages = []string{"testmod/pubapi"}
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg})

	var syms []string
	for _, f := range res.Findings {
		if f.Path == "pubapi/api.go" {
			t.Errorf("publicPackages file pubapi/api.go should not produce findings: %+v", f)
		}
		if f.Kind == "unused-export" {
			sym, _ := f.Extra["symbol"].(string)
			syms = append(syms, sym)
		}
	}
	if len(syms) != 1 || syms[0] != "DeadExport" {
		t.Errorf("expected only DeadExport, got %v", syms)
	}
}

// A module with no main package is a library: other modules import its
// non-internal packages, so they must not be reported as unused files and
// their exports stay live. A module with a main package is unchanged.
func TestLibraryModuleKeepsPublicAPI(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	for _, app := range []bool{false, true} {
		dir := t.TempDir()
		// strutil intentionally has no _test.go so reachability depends on
		// library-module detection rather than test-package roots.
		files := map[string]string{
			"go.mod":                    "module testmod\n\ngo 1.24\n",
			"strutil/strutil.go":        "package strutil\n\nfunc Reverse(s string) string { return s }\n",
			"internal/unused/unused.go": "package unused\n\nfunc Helper() int { return 1 }\n",
		}
		if app {
			files["main.go"] = "package main\n\nfunc main() {}\n"
		}
		for name, body := range files {
			full := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cfg := config.Defaults()
		cfg.Root = dir
		ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
		if err != nil {
			t.Fatal(err)
		}
		proj := facts.Build(ld)
		res := Run(&Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg})

		got := map[string]bool{}
		for _, f := range res.Findings {
			got[f.Kind+" "+f.Path] = true
		}
		if got["unused-file strutil/strutil.go"] != app {
			t.Errorf("app=%v: unused-file strutil/strutil.go reported=%v, want %v (findings %v)", app, !app, app, got)
		}
		if got["unused-export strutil/strutil.go"] {
			t.Errorf("app=%v: exported Reverse must not be an unused-export", app)
		}
		if !got["unused-file internal/unused/unused.go"] {
			t.Errorf("app=%v: an unimported internal package is still an unused file, got %v", app, got)
		}
		note := len(res.Diags) == 1 && res.Diags[0].Kind == "library-module" && res.Diags[0].Path == "testmod"
		if note == app {
			t.Errorf("app=%v: library-module note emitted=%v, diags %+v", app, note, res.Diags)
		}
	}
}

func TestEmbeddedFieldsPromotingMethods(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":     "module testmod\n\ngo 1.24\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ./ext\n",
		"ext/go.mod": "module example.com/ext\n\ngo 1.24\n",
		"ext/ext.go": `package ext

type Store interface {
	Get(id string) (string, error)
	Put(id, v string) error
}

func Load(s Store, id string) (string, error) { return s.Get(id) }

type GreeterServer interface {
	Greet(name string) string
	mustEmbedUnimplementedGreeterServer()
}

type UnimplementedGreeterServer struct{}

func (UnimplementedGreeterServer) Greet(string) string                  { return "unimplemented" }
func (UnimplementedGreeterServer) mustEmbedUnimplementedGreeterServer() {}

func Register(s GreeterServer) string { return s.Greet("world") }
`,
		"server/server.go": `package server

import "example.com/ext"

type Greeter struct {
	ext.UnimplementedGreeterServer
}

func (Greeter) Greet(name string) string { return "hello " + name }

func Run() string { return ext.Register(&Greeter{}) }

type meta struct{ ID int }

type Record struct {
	meta
	Name string
}

func Name(r Record) string { return r.Name }

type ghost struct {
	ext.UnimplementedGreeterServer
}
`,
		"server/server_test.go": `package server

import (
	"testing"

	"example.com/ext"
)

type fakeStore struct {
	ext.Store
	data map[string]string
}

func (f fakeStore) Get(id string) (string, error) { return f.data[id], nil }

func TestLoad(t *testing.T) {
	v, err := ext.Load(fakeStore{data: map[string]string{"a": "1"}}, "a")
	if err != nil || v != "1" {
		t.Fatalf("got %q, %v", v, err)
	}
}
`,
		"main.go": `package main

import (
	"fmt"

	"testmod/server"
)

func main() { fmt.Println(server.Run(), server.Name(server.Record{})) }
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	doc, _ := runAnalysis(t, dir)

	var unusedFields []string
	ghostReported := false
	for _, f := range doc.Visible() {
		if f.Kind == "unused-field" {
			unusedFields = append(unusedFields, f.Path+":"+f.Extra["struct"].(string)+"."+f.Extra["field"].(string))
		}
		if f.Kind == "unused-type" && f.Extra["symbol"] == "ghost" {
			ghostReported = true
		}
	}
	// Greeter and fakeStore get methods from their embedded fields. Record.meta
	// promotes no method, so it stays reported. ghost is itself dead: it is
	// reported, and its field is hidden with it.
	want := "server/server.go:meta.ID server/server.go:Record.meta"
	if got := strings.Join(unusedFields, " "); got != want || !ghostReported {
		t.Errorf("unused-field = %q, want %q; ghost reported as unused type: %v", got, want, ghostReported)
	}
}

func TestMethodsSatisfyingDependencyInterfaces(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":     "module testmod\n\ngo 1.24\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ./ext\n",
		"ext/go.mod": "module example.com/ext\n\ngo 1.24\n",
		"ext/ext.go": `package ext

type Matcher interface {
	Matches(x any) bool
	Describe() string
}

func Expect(m Matcher, x any) bool { return m.Matches(x) && m.Describe() != "" }
`,
		"client/client.go": `package client

import (
	"flag"
	"fmt"
	"net/http"

	"example.com/ext"
)

type Client struct {
	HTTP *http.Client
	next http.RoundTripper
}

func New() *Client {
	c := &Client{next: http.DefaultTransport}
	c.HTTP = &http.Client{Transport: c}
	return c
}

func (c *Client) RoundTrip(r *http.Request) (*http.Response, error) { return c.next.RoundTrip(r) }

type ListFlag []string

func (l *ListFlag) String() string     { return fmt.Sprint(*l) }
func (l *ListFlag) Set(v string) error { *l = append(*l, v); return nil }

func RegisterFlags(fs *flag.FlagSet, l *ListFlag) { fs.Var(l, "tag", "repeatable tag") }

type IsOne struct{}

func (IsOne) Matches(x any) bool { return x == 1 }
func (IsOne) Describe() string   { return "is one" }
func (IsOne) NeverUsed()         {}

func NewMatcher() ext.Matcher { return IsOne{} }
`,
		"client/client_test.go": `package client

import (
	"testing"

	"example.com/ext"
)

// Test-only method attached to a non-test type implementing fmt.Stringer.
func (IsOne) String() string { return "is-one" }

type even struct{}

func (even) Matches(x any) bool { n, ok := x.(int); return ok && n%2 == 0 }
func (even) Describe() string   { return "even" }
func (even) String() string     { return "even matcher" }

func TestEven(t *testing.T) {
	t.Log(even{}, IsOne{})
	if !ext.Expect(even{}, 2) {
		t.Fatal("2 should match")
	}
}
`,
		"main.go": `package main

import (
	"flag"
	"fmt"

	"example.com/ext"
	"testmod/client"
)

func main() {
	var tags client.ListFlag
	client.RegisterFlags(flag.CommandLine, &tags)
	c := client.New()
	fmt.Println(c.HTTP != nil, ext.Expect(client.NewMatcher(), 1))
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	doc, _ := runAnalysis(t, dir)

	var unusedMethods []string
	for _, f := range doc.Visible() {
		if f.Kind == "unused-method" {
			unusedMethods = append(unusedMethods, f.Path+":"+f.Extra["receiver"].(string)+"."+f.Extra["symbol"].(string))
		}
	}
	// http.RoundTripper, flag.Value and ext.Matcher are declared outside the
	// module; even is declared in a _test.go file, and IsOne.String is a
	// test-only method on a non-test type. Only NeverUsed is dead.
	if len(unusedMethods) != 1 || unusedMethods[0] != "client/client.go:IsOne.NeverUsed" {
		t.Errorf("expected only IsOne.NeverUsed as unused-method, got %v", unusedMethods)
	}
}

func TestIndirectRequireImportedDirectly(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module testmod

go 1.24

require github.com/indirect/dep v1.0.0 // indirect

replace github.com/indirect/dep => ./dep
`,
		"main.go": `package main

import "github.com/indirect/dep/sub"

func main() { sub.Helper() }
`,
		"dep/go.mod": "module github.com/indirect/dep\n\ngo 1.24\n",
		"dep/sub/sub.go": `package sub

func Helper() {}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	doc, _ := runAnalysis(t, dir)
	var got []*report.Finding
	for _, f := range doc.Findings {
		if strings.HasSuffix(f.Kind, "-dependency") {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one dependency finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Kind != "indirect-dependency" || f.Rule != "indirect-dependencies" || f.Severity != config.Warn {
		t.Errorf("got kind %q rule %q severity %v, want indirect-dependency, indirect-dependencies, warn", f.Kind, f.Rule, f.Severity)
	}
	if f.Path != "main.go" || f.Line != 3 {
		t.Errorf("got %s:%d, want main.go:3", f.Path, f.Line)
	}
	if !strings.Contains(f.Message, "github.com/indirect/dep") || !strings.Contains(f.Message, "// indirect") {
		t.Errorf("message should name the module and its // indirect marker: %q", f.Message)
	}
	if len(f.Actions) != 1 || !strings.Contains(f.Actions[0].Description, "go mod tidy") {
		t.Errorf("action should suggest go mod tidy: %+v", f.Actions)
	}
}
