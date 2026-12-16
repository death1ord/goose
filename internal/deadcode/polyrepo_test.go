package deadcode

import (
	"context"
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

func writeFixtureFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func runBothBuildModes(t *testing.T, dir string, cfg *config.Config, opts Options) (*Result, *Result) {
	t.Helper()
	ldFull, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: !opts.Production})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	projFull := facts.Build(ldFull)
	resFull := Run(&Analysis{Proj: projFull, Graph: graph.Build(projFull), Cfg: cfg, Opts: opts})

	ldMeta, err := loader.LoadMeta(context.Background(), loader.Options{Dir: dir, Tests: !opts.Production})
	if err != nil {
		t.Fatalf("loader.LoadMeta failed: %v", err)
	}
	projStream := facts.BuildStreaming(ldMeta)
	resStream := Run(&Analysis{Proj: projStream, Graph: graph.Build(projStream), Cfg: cfg, Opts: opts})
	return resFull, resStream
}

func findingSet(findings []*report.Finding) map[string]bool {
	out := map[string]bool{}
	for _, f := range findings {
		if f.Hidden {
			continue
		}
		sym, _ := f.Extra["symbol"].(string)
		if sym == "" {
			sym, _ = f.Extra["package_name"].(string)
		}
		if recv, _ := f.Extra["receiver"].(string); recv != "" {
			sym = recv + "." + sym
		} else if st, _ := f.Extra["struct"].(string); st != "" {
			sym = st + "." + sym
		}
		out[f.Kind+":"+sym] = true
	}
	return out
}

func TestPolyrepoExternalInterfacesAndStructuralMethods(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	writeFixtureFiles(t, dir, map[string]string{
		"go.mod": `module testmod

go 1.24

require (
	example.com/ext v0.0.0
	testmod/subsdk v0.0.0
)

replace example.com/ext => ./ext

replace testmod/subsdk => ./subsdk
`,
		"ext/go.mod": "module example.com/ext\n\ngo 1.24\n",
		"ext/ext.go": `package ext

type Repo[K comparable, V any] interface {
	Get(k K) (V, bool)
	Put(k K, v V)
}

type Runner interface {
	Run() error
}

type Client interface {
	Call() string
}

func UseRepo[K comparable, V any](r Repo[K, V], k K, v V) (V, bool) {
	r.Put(k, v)
	return r.Get(k)
}

func RegisterValidator(v interface{ Validate() error }) error {
	return v.Validate()
}

func Start(r Runner) error {
	return r.Run()
}
`,
		"subsdk/go.mod": "module testmod/subsdk\n\ngo 1.24\n",
		"subsdk/subsdk.go": `package subsdk

type Plugin interface {
	PluginID() string
}

func Mount(p Plugin) string { return p.PluginID() }
`,
		"domain/money.go": `package domain

// Zero imports! Implements fmt.Stringer, json.Marshaler/Unmarshaler,
// sql.Scanner, io.Closer, and sort.Interface structurally.
type Money int64

func (m Money) String() string                  { return "money" }
func (m Money) MarshalJSON() ([]byte, error)    { return []byte("0"), nil }
func (m *Money) UnmarshalJSON(b []byte) error   { return nil }
func (m *Money) Scan(src any) error             { return nil }
func (m Money) Close() error                    { return nil }
func (m Money) TrulyDeadMethod() int            { return int(m) }

type MoneyList []Money

func (l MoneyList) Len() int           { return len(l) }
func (l MoneyList) Less(i, j int) bool { return l[i] < l[j] }
func (l MoneyList) Swap(i, j int)      { l[i], l[j] = l[j], l[i] }
`,
		"app/app.go": `package app

import (
	"example.com/ext"
	"testmod/subsdk"
)

// Type alias to external interface.
type AliasClient = ext.Client

type memRepo struct{ m map[string]int }

func (r *memRepo) Get(k string) (int, bool) { v, ok := r.m[k]; return v, ok }
func (r *memRepo) Put(k string, v int)      { r.m[k] = v }
func (r *memRepo) DeadRepoMethod()          {}

type checked struct{}

func (checked) Validate() error { return nil }

type baseRunner struct{}

func (baseRunner) Run() error { return nil }

type Service struct {
	baseRunner
}

type myPlugin struct{}

func (myPlugin) PluginID() string { return "p1" }

func Boot() {
	r := &memRepo{m: map[string]int{}}
	_, _ = ext.UseRepo[string, int](r, "a", 1)
	_ = ext.RegisterValidator(checked{})
	_ = ext.Start(Service{})
	_ = subsdk.Mount(myPlugin{})
}
`,
		"app/app_test.go": `package app

import "testing"

func TestAlias(t *testing.T) {
	var c AliasClient
	_ = c
}
`,
		"main.go": `package main

import (
	"testmod/app"
	"testmod/domain"
)

func main() {
	app.Boot()
	var m domain.Money
	var l domain.MoneyList
	_, _ = m, l
}
`,
	})

	cfg := config.Defaults()
	cfg.Root = dir
	for _, pair := range []struct {
		name string
		res  *Result
	}{
		{"Build", nil},
		{"BuildStreaming", nil},
	} {
		_ = pair
	}
	resFull, resStream := runBothBuildModes(t, dir, cfg, Options{})
	for _, tc := range []struct {
		mode string
		res  *Result
	}{{"Build", resFull}, {"BuildStreaming", resStream}} {
		got := findingSet(tc.res.Findings)
		for _, noFP := range []string{
			"unused-method:memRepo.Get",
			"unused-method:memRepo.Put",
			"unused-method:checked.Validate",
			"unused-method:baseRunner.Run",
			"unused-method:myPlugin.PluginID",
			"unused-method:Money.String",
			"unused-method:Money.MarshalJSON",
			"unused-method:Money.UnmarshalJSON",
			"unused-method:Money.Scan",
			"unused-method:Money.Close",
			"unused-method:MoneyList.Len",
			"unused-method:MoneyList.Less",
			"unused-method:MoneyList.Swap",
			"unused-type:AliasClient",
		} {
			if got[noFP] {
				t.Errorf("[%s] false positive %s; all=%v", tc.mode, noFP, got)
			}
		}
		for _, wantTP := range []string{
			"unused-method:memRepo.DeadRepoMethod",
			"unused-method:Money.TrulyDeadMethod",
		} {
			if !got[wantTP] {
				t.Errorf("[%s] missed true positive %s; all=%v", tc.mode, wantTP, got)
			}
		}
	}
}

func TestPolyrepoReflectionAndEmbeddedDataStructs(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	writeFixtureFiles(t, dir, map[string]string{
		"go.mod": `module testmod

go 1.24

require example.com/extcodec v0.0.0

replace example.com/extcodec => ./extcodec
`,
		"extcodec/go.mod": "module example.com/extcodec\n\ngo 1.24\n",
		"extcodec/codec.go": `package extcodec

type Model struct {
	ID        uint
	CreatedAt int64
}

type Envelope[T any] struct {
	Data T ` + "`json:\"data\"`" + `
}

func WriteJSON(v any) error { _ = v; return nil }
`,
		"models/models.go": `package models

import (
	"encoding/json"

	"example.com/extcodec"
)

// Tagged ORM/DB struct in a non-entry package using external codec.
type UserRow struct {
	extcodec.Model
	Email   string ` + "`gorm:\"column:email\" db:\"email\"`" + `
	Skipped string ` + "`json:\"-\"`" + `
}

// Passed to external polyrepo wrapper taking any.
type OutboundDTO struct {
	OrderID string
	Amount  int
}

// Passed inside external generic Envelope[T] to json.Marshal.
type InnerItem struct {
	SKU string
}

// Exported field promoted through unexported embedded struct serialized by json.
type baseMeta struct {
	TraceID string ` + "`json:\"trace_id\"`" + `
}
type EventResp struct {
	baseMeta
	Name string ` + "`json:\"name\"`" + `
}

func Exercise() {
	var u UserRow
	_ = u
	_ = extcodec.WriteJSON(OutboundDTO{})
	_, _ = json.Marshal(extcodec.Envelope[InnerItem]{})
	_, _ = json.Marshal(EventResp{})
}
`,
		"main.go": `package main

import "testmod/models"

func main() {
	models.Exercise()
}
`,
	})

	cfg := config.Defaults()
	cfg.Root = dir
	resFull, resStream := runBothBuildModes(t, dir, cfg, Options{})
	for _, tc := range []struct {
		mode string
		res  *Result
	}{{"Build", resFull}, {"BuildStreaming", resStream}} {
		got := findingSet(tc.res.Findings)
		for _, noFP := range []string{
			"unused-field:UserRow.Model",
			"unused-field:UserRow.Email",
			"unused-field:OutboundDTO.OrderID",
			"unused-field:OutboundDTO.Amount",
			"unused-field:InnerItem.SKU",
			"unused-field:EventResp.baseMeta",
			"unused-field:baseMeta.TraceID",
			"unused-field:EventResp.Name",
		} {
			if got[noFP] {
				t.Errorf("[%s] false positive %s; all=%v", tc.mode, noFP, got)
			}
		}
		if !got["unused-field:UserRow.Skipped"] {
			t.Errorf("[%s] expected json:\"-\" field UserRow.Skipped to remain flagged; got=%v", tc.mode, got)
		}
	}
}

func TestPolyrepoLibraryHybridTransitiveAPIAndFixGuardrail(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	// Part A: Library with auxiliary examples/main.go stays detected as library,
	// preserves unexported embedded promoted methods + helpers, and transitive API types.
	dirA := t.TempDir()
	writeFixtureFiles(t, dirA, map[string]string{
		"go.mod": "module example.com/mysdk\n\ngo 1.24\n",
		"examples/demo/main.go": `package main

func main() {}
`,
		"sdk.go": `package mysdk

import "example.com/mysdk/internal/model"

type baseClient struct {
	host string
}

func (b *baseClient) Ping() error { return b.dial() }
func (b *baseClient) dial() error { _ = b.host; return nil }

type Client struct {
	baseClient
}

func NewClient(h string) *Client {
	return &Client{baseClient: baseClient{host: h}}
}

func FetchProfile() *model.Profile {
	return &model.Profile{ID: "1"}
}
`,
		"internal/model/profile.go": `package model

type Profile struct {
	ID    string
	Email string
}

func (p *Profile) DisplayName() string { return p.format() }
func (p *Profile) format() string      { return p.ID }
`,
		"internal/dead/dead.go": `package dead

func DeadInternalExport() {}
`,
	})
	cfgA := config.Defaults()
	cfgA.Root = dirA
	_, resA := runBothBuildModes(t, dirA, cfgA, Options{})
	gotA := findingSet(resA.Findings)
	for _, noFP := range []string{
		"unused-export:NewClient",
		"unused-export:FetchProfile",
		"unused-field:Client.baseClient",
		"unused-method:baseClient.Ping",
		"unused-method:baseClient.dial",
		"unused-field:Profile.Email",
		"unused-method:Profile.DisplayName",
		"unused-method:Profile.format",
	} {
		if gotA[noFP] {
			t.Errorf("Part A false positive %s; all=%v", noFP, gotA)
		}
	}
	if !gotA["unused-file:"] {
		// internal/dead/dead.go should still be caught as unused-file with AutoFixable=true.
		foundDeadInternal := false
		for _, f := range resA.Findings {
			if f.Kind == "unused-file" && f.Path == "internal/dead/dead.go" {
				foundDeadInternal = true
				if len(f.Actions) == 0 || !f.Actions[0].AutoFixable {
					t.Errorf("expected internal/ unused-file to remain AutoFixable=true, got %+v", f.Actions)
				}
			}
		}
		if !foundDeadInternal {
			t.Errorf("expected internal/dead/dead.go to be flagged as unused-file; got %+v", resA.Findings)
		}
	}

	// Part B: Hybrid cmd/ + pkg/ repo with Polyrepo=true vs Polyrepo=false (guardrail check).
	dirB := t.TempDir()
	writeFixtureFiles(t, dirB, map[string]string{
		"go.mod": "module example.com/hybrid\n\ngo 1.24\n",
		"cmd/cli/main.go": `package main

import "example.com/hybrid/pkg/api"

func main() { api.UsedByCLI() }
`,
		"pkg/api/api.go": `package api

func UsedByCLI() {}
func ExportedForExternalRepos() {}
func unusedLocalHelper() {}
`,
	})
	cfgB := config.Defaults()
	cfgB.Root = dirB
	cfgB.Polyrepo = true
	_, resPoly := runBothBuildModes(t, dirB, cfgB, Options{})
	gotPoly := findingSet(resPoly.Findings)
	if gotPoly["unused-export:ExportedForExternalRepos"] {
		t.Errorf("Polyrepo=true must preserve pkg/api exports; got %v", gotPoly)
	}
	if !gotPoly["unused-unexported:unusedLocalHelper"] {
		t.Errorf("Polyrepo=true must still report dead unexported helper; got %v", gotPoly)
	}

	// Without Polyrepo=true, ExportedForExternalRepos IS reported, but AutoFixable
	// must be FALSE by default (safe guardrail) and TRUE only with FixExports=true.
	cfgBNoPoly := config.Defaults()
	cfgBNoPoly.Root = dirB
	_, resDefault := runBothBuildModes(t, dirB, cfgBNoPoly, Options{})
	var expFinding, unexpFinding *report.Finding
	for _, f := range resDefault.Findings {
		sym, _ := f.Extra["symbol"].(string)
		if sym == "ExportedForExternalRepos" {
			expFinding = f
		}
		if sym == "unusedLocalHelper" {
			unexpFinding = f
		}
	}
	if expFinding == nil || len(expFinding.Actions) == 0 || expFinding.Actions[0].AutoFixable {
		t.Errorf("non-internal export must have AutoFixable=false by default, got %+v", expFinding)
	}
	if unexpFinding == nil || len(unexpFinding.Actions) == 0 || !unexpFinding.Actions[0].AutoFixable {
		t.Errorf("unexported helper must remain AutoFixable=true, got %+v", unexpFinding)
	}
	_, resOptInFix := runBothBuildModes(t, dirB, cfgBNoPoly, Options{FixExports: true})
	for _, f := range resOptInFix.Findings {
		if sym, _ := f.Extra["symbol"].(string); sym == "ExportedForExternalRepos" {
			if len(f.Actions) == 0 || !f.Actions[0].AutoFixable {
				t.Errorf("FixExports=true must set AutoFixable=true on non-internal export, got %+v", f.Actions)
			}
		}
	}
}

func TestPolyrepoGoModToolsAndCVEPins(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	writeFixtureFiles(t, dir, map[string]string{
		"go.mod": `module testmod

go 1.24

tool example.com/mytool/cmd/gen

require (
	example.com/mytool v0.0.0
	example.com/mid v0.0.0
	example.com/cvepin v0.0.0
	example.com/trulyunused v0.0.0
)

replace (
	example.com/mytool => ./mytool
	example.com/mid => ./mid
	example.com/cvepin => ./cvepin
	example.com/trulyunused => ./trulyunused
)
`,
		"mytool/go.mod":          "module example.com/mytool\n\ngo 1.24\n",
		"mytool/cmd/gen/main.go": "package main\nfunc main() {}\n",
		"cvepin/go.mod":          "module example.com/cvepin\n\ngo 1.24\n",
		"cvepin/cvepin.go":       "package cvepin\nfunc Safe() int { return 1 }\n",
		"mid/go.mod":             "module example.com/mid\n\ngo 1.24\n\nrequire example.com/cvepin v0.0.0\n\nreplace example.com/cvepin => ../cvepin\n",
		"mid/mid.go":             "package mid\nimport \"example.com/cvepin\"\nfunc Call() int { return cvepin.Safe() }\n",
		"trulyunused/go.mod":     "module example.com/trulyunused\n\ngo 1.24\n",
		"trulyunused/u.go":       "package trulyunused\n",
		"main.go":                "package main\nimport \"example.com/mid\"\nfunc main() { _ = mid.Call() }\n",
	})

	cfg := config.Defaults()
	cfg.Root = dir
	ldMeta, err := loader.LoadMeta(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("LoadMeta failed: %v", err)
	}
	proj := facts.BuildStreaming(ldMeta)
	res := Run(&Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg})
	got := findingSet(res.Findings)

	if got["unused-dependency:example.com/mytool"] {
		t.Errorf("Go 1.24 tool directive dep must not be flagged unused-dependency; got %v", got)
	}
	if got["unused-dependency:example.com/cvepin"] {
		t.Errorf("MVS/CVE transitive pin must not be flagged unused-dependency; got %v", got)
	}
	if !got["unused-dependency:example.com/trulyunused"] {
		t.Errorf("expected truly unused dependency to still be reported; got %v", got)
	}
}

func TestPolyrepoRuntimeHazardsPerfAndOptInHygiene(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	writeFixtureFiles(t, dir, map[string]string{
		"go.mod": `module example.com/sdklib

go 1.24

require example.com/ext v0.0.0

replace example.com/ext => ./ext
`,
		"ext/go.mod": "module example.com/ext\n\ngo 1.24\n",
		"ext/ext.go": `package ext

import "sync"

var SharedMu sync.RWMutex

type ExtErr struct{ msg string }

func (e *ExtErr) Error() string { return e.msg }

func NewExtErr(cause error) *ExtErr { return &ExtErr{msg: "non-nil"} }

type ClientOpts struct {
	InsecureSkipVerify bool
}

type Client struct{}

type CacheLinePad [64]byte

func RegisterHandler(fn func(a int, b string)) { fn(1, "x") }
func StoreAny(v any)                           { _ = v }
`,
		"sdk.go": `package sdklib

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"sync"

	"example.com/ext"
)

// Exported RWMutex in a library package (external consumers may call RLock).
var PublicMu sync.RWMutex

type ExportedStore struct {
	sync.RWMutex
	val int
}

func (s *ExportedStore) Set(v int) {
	s.Lock()
	s.val = v
	s.Unlock()
}

// Unexported RWMutex only ever exclusively locked -> true positive.
var privateWriteOnlyMu sync.RWMutex

// Exported response DTO (written locally, read by external consumers).
type PublicResponse struct {
	RequestID string
	Status    int
	internal  int
}

var PublicVersion = "v1"

// Unexported type whose name matches a callback parameter name & type param name.
type client struct{ id int }
type item struct{ id int }

func RegisterCallback(cb func(client *ext.Client)) { _ = cb }
func MapSlice[item any](in []item) []item          { return in }
func ActualLeak() client                           { return client{} }

// Interface redeclaring io.Reader's Read (invoked inside io.Copy, not directly).
type CustomStream interface {
	Read(p []byte) (int, error)
	NeverCalledLocally() error
}

type myStream struct{}

func (myStream) Read(p []byte) (int, error) { return 0, io.EOF }
func (myStream) NeverCalledLocally() error  { return nil }

// Padded struct with explicit CacheLinePad must not suggest reordering.
type PaddedCounters struct {
	flag bool
	_pad ext.CacheLinePad
	n    int64
}

func PublicAPI(ctx context.Context, reserved int) *PublicResponse {
	// 1. External dependency's RWMutex: must NOT trigger rwmutex-never-rlocked.
	ext.SharedMu.Lock()
	ext.SharedMu.Unlock()

	// 2. Exported library RWMutex: must NOT trigger rwmutex-never-rlocked.
	PublicMu.Lock()
	PublicMu.Unlock()

	// 3. Private RWMutex: MUST trigger rwmutex-never-rlocked.
	privateWriteOnlyMu.Lock()
	privateWriteOnlyMu.Unlock()

	// 4. http.Header.Get under mutex: must NOT trigger lock-held-across-io.
	var mu sync.Mutex
	hdr := http.Header{}
	mu.Lock()
	_ = hdr.Get("X-Trace-ID")
	mu.Unlock()

	// 5. External struct with InsecureSkipVerify: true -> must NOT trigger security-sink.
	_ = ext.ClientOpts{InsecureSkipVerify: true}
	// Real crypto/tls.Config -> MUST trigger security-sink.
	_ = &tls.Config{InsecureSkipVerify: true}

	// 6. Channel send & type-conversion escape for cancel -> must NOT trigger context-leak.
	ch := make(chan context.CancelFunc, 1)
	_, c1 := context.WithCancel(ctx)
	ch <- c1
	_, c2 := context.WithCancel(ctx)
	ext.StoreAny(any(c2))

	// 7. Callback passed as function value -> unused param must NOT be flagged.
	ext.RegisterHandler(callbackHandler)
	_ = directUnusedParam(1, 2)

	// 8. CustomStream passed to io.Copy -> Read is external structural method.
	var cs CustomStream = myStream{}
	_, _ = io.Copy(io.Discard, cs)

	PublicVersion = "v2"
	_ = PaddedCounters{flag: true, n: 1}
	return &PublicResponse{RequestID: "r1", Status: 200, internal: 9}
}

func callbackHandler(a int, unusedByCallback string) { _ = a }
func directUnusedParam(used int, unusedDirect int) int {
	return used
}

// 1-arg external constructor passed nil -> must NOT trigger nil-error-interface.
func GoodExternalConstructor() error {
	return ext.NewExtErr(nil)
}

// Direct typed-nil conversion -> MUST trigger nil-error-interface.
func BadTypedNilConversion() error {
	return (*ext.ExtErr)(nil)
}
`,
	})

	cfg := config.Defaults()
	cfg.Root = dir
	for _, r := range []string{
		"write-only-fields",
		"write-only-variables",
		"unused-interface-methods",
		"unused-parameters",
		"private-type-leaks",
		"security-sink",
		"struct-padding",
	} {
		cfg.Rules[r] = string(config.Warn)
	}

	resFull, resStream := runBothBuildModes(t, dir, cfg, Options{})
	for _, tc := range []struct {
		mode string
		res  *Result
	}{{"Build", resFull}, {"BuildStreaming", resStream}} {
		got := findingSet(tc.res.Findings)

		// False positives that MUST be absent:
		for _, noFP := range []string{
			"rwmutex-never-rlocked:SharedMu",
			"rwmutex-never-rlocked:PublicMu",
			"rwmutex-never-rlocked:ExportedStore.RWMutex",
			"nil-error-interface:GoodExternalConstructor",
			"lock-held-across-io:PublicAPI",
			"context-leak:PublicAPI",
			"write-only-field:PublicResponse.RequestID",
			"write-only-field:PublicResponse.Status",
			"write-only-variable:PublicVersion",
			"unused-interface-method:CustomStream.Read",
			"unused-parameter:reserved",
			"unused-parameter:unusedByCallback",
			"struct-padding:PaddedCounters",
		} {
			if got[noFP] {
				t.Errorf("[%s] false positive %s; all=%v", tc.mode, noFP, got)
			}
		}
		// Check private-type-leak specifically: only ActualLeak, NOT RegisterCallback or MapSlice.
		var leaks []string
		var secSinks int
		for _, f := range tc.res.Findings {
			if f.Kind == "private-type-leak" {
				sym, _ := f.Extra["symbol"].(string)
				leaks = append(leaks, sym)
			}
			if f.Kind == "security-sink" {
				secSinks++
			}
		}
		if len(leaks) != 1 || leaks[0] != "ActualLeak" {
			t.Errorf("[%s] expected only ActualLeak for private-type-leak, got %v", tc.mode, leaks)
		}
		if secSinks != 1 {
			t.Errorf("[%s] expected exactly 1 security-sink (tls.Config only, not ext.ClientOpts), got %d", tc.mode, secSinks)
		}

		// True positives that MUST still be caught:
		for _, wantTP := range []string{
			"rwmutex-never-rlocked:privateWriteOnlyMu",
			"nil-error-interface:BadTypedNilConversion",
			"write-only-field:PublicResponse.internal",
			"unused-parameter:unusedDirect",
		} {
			if !got[wantTP] {
				t.Errorf("[%s] missed true positive %s; all=%v", tc.mode, wantTP, got)
			}
		}
	}
}

func TestParentGoWorkDoesNotLeakSiblingRequires(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	parent := t.TempDir()
	writeFixtureFiles(t, parent, map[string]string{
		"go.work":          "go 1.24\n\nuse (\n\t./app\n\t./sibling\n)\n",
		"app/go.mod":       "module example.com/app\n\ngo 1.24\n",
		"app/main.go":      "package main\n\nfunc main() {}\n",
		"sibling/go.mod":   "module example.com/sibling\n\ngo 1.24\n\nrequire example.com/sibdep v1.0.0\n\nreplace example.com/sibdep => ../sibdep\n",
		"sibling/lib.go":   "package sibling\n\nimport \"example.com/sibdep\"\n\nfunc Use() { sibdep.Ping() }\n",
		"sibdep/go.mod":    "module example.com/sibdep\n\ngo 1.24\n",
		"sibdep/sibdep.go": "package sibdep\n\nfunc Ping() {}\n",
	})
	t.Setenv("GOWORK", "")
	appDir := filepath.Join(parent, "app")
	ld, err := loader.Load(context.Background(), loader.Options{Dir: appDir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	cfg := config.Defaults()
	cfg.Root = appDir
	res := Run(&Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg})
	for _, f := range res.Findings {
		if f.Kind == "unused-dependency" {
			t.Errorf("sibling workspace require leaked into app/go.mod: %+v", f)
		}
	}
}

func TestConsumersHardeningDotImportSymlinkTransitiveAndOptInRules(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	parent := t.TempDir()
	svcDir := filepath.Join(parent, "svc")
	extTarget := t.TempDir()
	writeFixtureFiles(t, parent, map[string]string{
		"svc/go.mod":  "module example.com/svc\n\ngo 1.24\n",
		"svc/main.go": "package main\n\nfunc main() {}\n",
		"svc/models/user.go": `package models

type User struct {
	Email     string
	DeadField string
}

func (u *User) Format() string { return u.Email }
`,
		"svc/store/store.go": `package store

import "example.com/svc/models"

type DB struct{}

func Open(unusedForCompat int) *DB { return &DB{} }

func (d *DB) GetUser() *models.User { return &models.User{Email: "a@b.c"} }

func (d *DB) DeadMethod() {}

func DotHelper() string { return "dot" }

func SymlinkHelper() string { return "sym" }

func TrulyDead() {}
`,
		// Consumer 1: normal import accessing transitive models.User.Email + Format WITHOUT importing models.
		"consumer1/go.mod": "module example.com/c1\n\ngo 1.24\n",
		"consumer1/main.go": `package main

import (
	"fmt"
	"example.com/svc/store"
)

func main() {
	u := store.Open(1).GetUser()
	fmt.Println(u.Email, u.Format())
}
`,
		// Consumer 2: dot-import consumer.
		"consumer2/go.mod": "module example.com/c2\n\ngo 1.24\n",
		"consumer2/main.go": `package main

import (
	"fmt"
	. "example.com/svc/store"
)

func main() { fmt.Println(DotHelper()) }
`,
	})
	// Consumer 3: symlinked directory outside parent pointing into extTarget.
	writeFixtureFiles(t, extTarget, map[string]string{
		"go.mod": "module example.com/c3\n\ngo 1.24\n",
		"main.go": `package main

import "example.com/svc/store"

func main() { _ = store.SymlinkHelper() }
`,
	})
	if err := os.Symlink(extTarget, filepath.Join(parent, "consumer3-link")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	ld, err := loader.Load(context.Background(), loader.Options{Dir: svcDir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	cfg := config.Defaults()
	cfg.Root = svcDir
	cfg.Polyrepo = true
	cfg.Consumers = []string{"../*"}
	cfg.Rules["can-be-unexported"] = "warn"
	cfg.Rules["unused-parameters"] = "warn"

	a := &Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg}
	res := Run(a)
	got := map[string]bool{}
	for _, f := range res.Findings {
		if f.Hidden {
			continue
		}
		sym, _ := f.Extra["symbol"].(string)
		if f.Kind == "unused-field" {
			sym = f.Extra["struct"].(string) + "." + f.Extra["field"].(string)
		} else if f.Kind == "unused-method" {
			sym = f.Extra["receiver"].(string) + "." + f.Extra["method"].(string)
		}
		got[f.Kind+":"+sym] = true
	}

	// Must be kept alive (no false positives):
	for _, noFP := range []string{
		"unused-export:Open",
		"unused-export:DotHelper",
		"unused-export:SymlinkHelper",
		"unused-method:DB.GetUser",
		"unused-field:User.Email",
		"unused-method:User.Format",
		"can-be-unexported:Open",
		"unused-parameter:unusedForCompat",
	} {
		if got[noFP] {
			t.Errorf("unexpected false positive %s; all=%v", noFP, got)
		}
	}
	// Must remain dead (no over-crediting):
	for _, wantTP := range []string{
		"unused-export:TrulyDead",
		"unused-method:DB.DeadMethod",
		"unused-field:User.DeadField",
	} {
		if !got[wantTP] {
			t.Errorf("expected true positive %s; all=%v", wantTP, got)
		}
	}
	// Trace must report consumer liveness.
	tr := Trace(a, "store/store.go:Open")
	if !strings.Contains(tr, "consumer module") {
		t.Errorf("Trace should mention consumer module for store.Open, got:\n%s", tr)
	}
	// Non-existent consumers glob must emit a consumers diagnostic.
	cfgMissing := config.Defaults()
	cfgMissing.Root = svcDir
	cfgMissing.Consumers = []string{"../definitely-missing-*"}
	resMissing := Run(&Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfgMissing})
	sawDiag := false
	for _, d := range resMissing.Diags {
		if d.Kind == "consumers" {
			sawDiag = true
		}
	}
	if !sawDiag {
		t.Errorf("expected consumers diagnostic when glob matches 0 directories, got %+v", resMissing.Diags)
	}
}

func TestGormV1TransitiveWrapperHooks(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	writeFixtureFiles(t, dir, map[string]string{
		"go.mod":      "module testmod\n\ngo 1.24\n\nrequire (\n\texample.com/dbwrap v1.0.0\n\tgithub.com/jinzhu/gorm v1.9.16 // indirect\n)\n\nreplace (\n\texample.com/dbwrap => ./dbwrap\n\tgithub.com/jinzhu/gorm => ./gorm\n)\n",
		"gorm/go.mod": "module github.com/jinzhu/gorm\n\ngo 1.24\n",
		"gorm/gorm.go": `package gorm
type DB struct{}
func (db *DB) Create(v any) *DB { return db }
`,
		"dbwrap/go.mod": "module example.com/dbwrap\n\ngo 1.24\n\nrequire github.com/jinzhu/gorm v1.9.16\n\nreplace github.com/jinzhu/gorm => ../gorm\n",
		"dbwrap/wrap.go": `package dbwrap
import "github.com/jinzhu/gorm"
func Save(v any) { (&gorm.DB{}).Create(v) }
`,
		"models/item.go": `package models
type Item struct{ ID int }
func (i *Item) BeforeCreate() error { return nil }
func (i *Item) UnusedHook() error { return nil }
`,
		"main.go": `package main
import (
	"example.com/dbwrap"
	"testmod/models"
)
func main() { dbwrap.Save(&models.Item{ID: 1}) }
`,
	})
	doc, _ := runAnalysis(t, dir)
	var unused []string
	for _, f := range doc.Visible() {
		if f.Kind == "unused-method" {
			sym, _ := f.Extra["symbol"].(string)
			unused = append(unused, sym)
		}
	}
	if len(unused) != 1 || !strings.Contains(unused[0], "UnusedHook") {
		t.Errorf("want only UnusedHook unused via transitive gorm v1 wrapper, got %v", unused)
	}
}
