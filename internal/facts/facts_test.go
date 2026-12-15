package facts_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/loader"
)

func writeTestModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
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

func TestComputeComplexityNestingAndElseIf(t *testing.T) {
	src := `package p

func DeeplyNested(a, b, c bool) {
	if a {
		for b {
			switch {
			case c:
				fn := func() {
					if a {
					}
				}
				fn()
			}
		}
	}
}

func ElseIfChain(a, b, c bool) {
	if a {
	} else if b {
	} else if c {
	} else {
	}
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "test.go", src, 0)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	var deepFn, elseIfFn *ast.FuncDecl
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			switch fn.Name.Name {
			case "DeeplyNested":
				deepFn = fn
			case "ElseIfChain":
				elseIfFn = fn
			}
		}
	}

	if deepFn == nil || elseIfFn == nil {
		t.Fatal("could not find test functions")
	}

	deepComp := facts.ComputeComplexity(fset, deepFn)
	if deepComp.Cognitive <= deepComp.Cyclomatic {
		t.Errorf("DeeplyNested: expected Cognitive > Cyclomatic, got Cognitive=%d, Cyclomatic=%d",
			deepComp.Cognitive, deepComp.Cyclomatic)
	}

	elseIfComp := facts.ComputeComplexity(fset, elseIfFn)
	if elseIfComp.Cyclomatic != 4 {
		t.Errorf("ElseIfChain: Cyclomatic want 4, got %d", elseIfComp.Cyclomatic)
	}
	if elseIfComp.Cognitive != 4 {
		t.Errorf("ElseIfChain: Cognitive want 4, got %d", elseIfComp.Cognitive)
	}
}

func TestBuildFieldLineNumbers(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"model.go": `package testmod

type Sample struct {
	First  string
	Second int
}
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	firstKey := facts.MakeKey(facts.KindField, "testmod", "Sample", "First")
	secondKey := facts.MakeKey(facts.KindField, "testmod", "Sample", "Second")

	first := proj.Entities[firstKey]
	second := proj.Entities[secondKey]

	if first == nil {
		t.Fatalf("missing entity for %s", firstKey)
	}
	if second == nil {
		t.Fatalf("missing entity for %s", secondKey)
	}

	if first.Line != 4 {
		t.Errorf("First field line want 4, got %d", first.Line)
	}
	if second.Line != 5 {
		t.Errorf("Second field line want 5, got %d", second.Line)
	}

	firstSpans := proj.EntitySpans[firstKey]
	if len(firstSpans) == 0 || firstSpans[0].StartLine != 4 || firstSpans[0].EndLine != 4 {
		t.Errorf("First field span want [4, 4], got %+v", firstSpans)
	}
	secondSpans := proj.EntitySpans[secondKey]
	if len(secondSpans) == 0 || secondSpans[0].StartLine != 5 || secondSpans[0].EndLine != 5 {
		t.Errorf("Second field span want [5, 5], got %+v", secondSpans)
	}
}

func TestBuildReflectionCreditsNestedSliceFieldsInTestFile(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"model.go": `package testmod

type Inner struct {
	Name string ` + "`json:\"name\"`" + `
}

type Outer struct {
	Items []Inner ` + "`json:\"items\"`" + `
}

func NewOuter() Outer {
	return Outer{Items: []Inner{{Name: "test"}}}
}
`,
		"model_test.go": `package testmod

import (
	"encoding/json"
	"testing"
)

func TestMarshal(t *testing.T) {
	o := NewOuter()
	_, _ = json.Marshal(o)
}
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	innerTypeKey := facts.MakeKey(facts.KindType, "testmod", "", "Inner")
	outerItemsKey := facts.MakeKey(facts.KindField, "testmod", "Outer", "Items")
	innerNameKey := facts.MakeKey(facts.KindField, "testmod", "Inner", "Name")

	outerUses := proj.Uses[outerItemsKey]
	if len(outerUses) == 0 {
		t.Errorf("expected uses for Outer.Items, got 0")
	}

	innerTypeUses := proj.Uses[innerTypeKey]
	if len(innerTypeUses) == 0 {
		t.Errorf("expected uses for Inner type, got 0")
	}

	innerNameUses := proj.Uses[innerNameKey]
	if len(innerNameUses) == 0 {
		t.Errorf("expected uses for Inner.Name field, got 0")
	}
}

func TestBuildCreditsErrorAndUnwrapMethods(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"myerr/err.go": `package myerr

type CustomErr struct {
	Msg string
	Err error
}

func (e CustomErr) Error() string {
	return e.Msg
}

func (e CustomErr) Unwrap() error {
	return e.Err
}

func New(msg string, err error) error {
	return CustomErr{Msg: msg, Err: err}
}
`,
		"main.go": `package main

import "testmod/myerr"

func main() {
	_ = myerr.New("fail", nil)
}
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	errorMethodKey := facts.MakeKey(facts.KindMethod, "testmod/myerr", "CustomErr", "Error")
	unwrapMethodKey := facts.MakeKey(facts.KindMethod, "testmod/myerr", "CustomErr", "Unwrap")

	errorUses := proj.Uses[errorMethodKey]
	if len(errorUses) == 0 {
		t.Errorf("expected uses for CustomErr.Error, got 0")
	}

	unwrapUses := proj.Uses[unwrapMethodKey]
	if len(unwrapUses) == 0 {
		t.Errorf("expected uses for CustomErr.Unwrap, got 0")
	}
}

func TestBuildCreditsStdInterfaceOfIndirectDependency(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		// fmt is only an indirect dependency, reached through flag.
		"main.go": `package main

import _ "flag"

type T struct{}

func (T) String() string { return "t" }

func main() { println(T{} == T{}) }
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	stringKey := facts.MakeKey(facts.KindMethod, "testmod", "T", "String")
	if len(proj.Uses[stringKey]) == 0 {
		t.Errorf("expected T.String to be credited via fmt.Stringer, got 0 uses")
	}
}

func TestFactsAccessors(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"lib.go": "package testmod\n\n" +
			"// " + "goose-ignore-file dead-code -- reason\n" +
			"// ExportedFunc is an exported API function.\n" +
			"func ExportedFunc() {\n" +
			"\tvar local int\n" +
			"\t_ = local\n" +
			"}\n",
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	funcKey := facts.MakeKey(facts.KindFunc, "testmod", "", "ExportedFunc")
	ent := proj.Entity(funcKey)
	if ent == nil {
		t.Fatalf("Entity(%s) returned nil", funcKey)
	}

	if !proj.IsExportedAPI(funcKey) {
		t.Errorf("IsExportedAPI(%s) = false, want true", funcKey)
	}

	fileFacts := proj.File(ent.File)
	if fileFacts == nil {
		t.Fatalf("File(%s) returned nil", ent.File)
	}

	if len(fileFacts.Suppressions) == 0 {
		t.Fatalf("expected at least 1 suppression in %s", ent.File)
	}
	sup := fileFacts.Suppressions[0]
	if sup.Col < 0 {
		t.Errorf("unexpected negative Col: %d", sup.Col)
	}

	uses := proj.UsesOf(funcKey)
	_ = uses

	var u facts.UseSite
	_ = u.Containing()
}

func TestAccuracyHardening(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"acc.go": "package testmod\n\n" +
			"import \"encoding/json\"\n\n" +
			"type Alpha struct {\n" +
			"\tName string\n" +
			"}\n\n" +
			"type Beta struct {\n" +
			"\tName string\n" +
			"}\n\n" +
			"type OptionsTarget struct {\n" +
			"\tOptional string `json:\",omitempty\"`\n" +
			"}\n\n" +
			"type TargetAlias = OptionsTarget\n\n" +
			"var RawText = \"\" +\n" +
			"\t\"// \" + \"goose-ignore-next-line unused-export\"\n\n" +
			"var BacktickRaw = `" + "\n// " + "goose-ignore-next-line unused-export\n`\n\n" +
			"func SerializeAlias(v TargetAlias) ([]byte, error) {\n" +
			"\treturn json.Marshal(v)\n" +
			"}\n",
		"acc_test.go": `package testmod

import "testing"

func TestSharedFieldInTest(t *testing.T) {
	a := Alpha{Name: "alpha"}
	b := Beta{Name: "beta"}
	if a.Name == b.Name {
		t.Fatal("unexpected equal")
	}
}
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	// 1. Disambiguates shared field name "Name" between Alpha and Beta from _test.go.
	alphaNameKey := facts.MakeKey(facts.KindField, "testmod", "Alpha", "Name")
	betaNameKey := facts.MakeKey(facts.KindField, "testmod", "Beta", "Name")
	if len(proj.LiveUses(alphaNameKey)) == 0 {
		t.Errorf("expected live uses on Alpha.Name from test file, got 0")
	}
	if len(proj.LiveUses(betaNameKey)) == 0 {
		t.Errorf("expected live uses on Beta.Name from test file, got 0")
	}

	// 2. Raw string literal containing ignore comment must NOT produce a suppression.
	for _, ff := range proj.Files {
		if len(ff.Suppressions) > 0 {
			t.Errorf("unexpected suppression in %s: %+v", ff.Rel, ff.Suppressions)
		}
	}

	// 3 & 4. Options-only json:",omitempty" tag + type alias TargetAlias resolve and credit Optional.
	optFieldKey := facts.MakeKey(facts.KindField, "testmod", "OptionsTarget", "Optional")
	ent := proj.Entity(optFieldKey)
	if ent == nil || ent.Field == nil || len(ent.Field.TagNames) == 0 {
		t.Fatalf("expected non-empty TagNames on json:\",omitempty\" field, got %+v", ent)
	}
	if len(proj.LiveUses(optFieldKey)) == 0 {
		t.Errorf("expected OptionsTarget.Optional to be credited via TargetAlias reflection, got 0")
	}
}

func TestLeakChecksFollowLiteralsBareReturnsAndClosingWrites(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"leaks.go": `package testmod

import (
	"bytes"
	"context"
	"net/http"
)

type poller struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// Handled: the CancelFunc is stored in a composite literal.
func storesCancelInLiteral(parent context.Context) *poller {
	ctx, cancel := context.WithCancel(parent)
	return &poller{ctx: ctx, cancel: cancel}
}

// Leak: the literal holds ctx, not cancel.
func leaksCancelBesideLiteral(parent context.Context) *poller {
	ctx, cancel := context.WithCancel(parent)
	_ = cancel
	return &poller{ctx: ctx}
}

// Handled: a bare return hands the named result to the caller.
func bareReturnsResp(c *http.Client, url string) (resp *http.Response, err error) {
	resp, err = c.Get(url)
	return
}

// Leak: resp is not a named result, so the bare return drops it.
func bareReturnDropsResp(c *http.Client, url string) (code int, err error) {
	resp, err := c.Get(url)
	if err != nil {
		return
	}
	code = resp.StatusCode
	return
}

// Leak: the bare return belongs to the closure, not to this function.
func closureBareReturnDropsResp(c *http.Client, url string) (resp *http.Response, err error) {
	resp, err = c.Get(url)
	func() {
		if err != nil {
			return
		}
	}()
	return nil, err
}

// Handled: (*http.Response).Write closes the body.
func writesResp(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := resp.Write(&buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// Leak: http.Header.Write does not close the body.
func writesHeaderOnly(c *http.Client, url string) string {
	resp, err := c.Get(url)
	if err != nil {
		return ""
	}
	var buf bytes.Buffer
	_ = resp.Header.Write(&buf)
	return buf.String()
}
`,
		"leaks_test.go": `package testmod

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Handled: a ResponseRecorder result has an in-memory body.
func TestRecorderResult(t *testing.T) {
	rec := httptest.NewRecorder()
	http.NotFoundHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	res := rec.Result()
	if res.StatusCode != http.StatusNotFound {
		t.Fatal(res.StatusCode)
	}
}

// Leak: a response from a test server has a real network body.
func TestServerResponse(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	res, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.StatusCode
}
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	got := map[string]bool{}
	for _, ff := range proj.Files {
		for _, gi := range ff.GoIssues {
			if gi.Kind == "context-leak" || gi.Kind == "unclosed-body" {
				got[gi.Kind+":"+gi.Symbol] = true
			}
		}
	}
	want := []string{
		"context-leak:leaksCancelBesideLiteral",
		"unclosed-body:bareReturnDropsResp",
		"unclosed-body:closureBareReturnDropsResp",
		"unclosed-body:writesHeaderOnly",
		"unclosed-body:TestServerResponse",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing true leak %s; got %v", w, got)
		}
		delete(got, w)
	}
	for extra := range got {
		t.Errorf("false positive %s", extra)
	}
}

func TestBuildStreamingParityWithBuild(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"lib/lib.go": `package lib

import (
	"encoding/json"
	"fmt"
)

type Box[T any] struct {
	Value T
}

func (b Box[T]) String() string { return fmt.Sprint(b.Value) }

type Payload struct {
	ID string ` + "`json:\"id\"`" + `
}

func secret() int { return 42 }

func Encode(p Payload) ([]byte, error) { return json.Marshal(p) }
`,
		"lib/export_test.go": `package lib

func ExportedForTest() int { return secret() }
`,
		"lib/lib_ext_test.go": `package lib_test

import (
	"testing"

	"testmod/lib"
)

func TestExportHook(t *testing.T) {
	if lib.ExportedForTest() != 42 {
		t.Fatal("bad hook")
	}
}
`,
		"main.go": `package main

import (
	"fmt"

	"testmod/lib"
)

func main() {
	b := lib.Box[int]{Value: 7}
	raw, _ := lib.Encode(lib.Payload{ID: "x"})
	fmt.Println(b, len(raw))
}
`,
	}
	dir := writeTestModule(t, files)

	ldFull, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	projFull := facts.Build(ldFull)

	ldMeta, err := loader.LoadMeta(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatalf("loader.LoadMeta failed: %v", err)
	}
	projStream := facts.BuildStreaming(ldMeta)

	if len(projFull.Entities) != len(projStream.Entities) {
		t.Fatalf("entity count mismatch: full=%d streaming=%d", len(projFull.Entities), len(projStream.Entities))
	}
	for k := range projFull.Entities {
		if projStream.Entities[k] == nil {
			t.Errorf("streaming missing entity %s", k)
		}
		fullLive := len(projFull.LiveUses(k)) > 0
		streamLive := len(projStream.LiveUses(k)) > 0
		if fullLive != streamLive {
			t.Errorf("liveness mismatch for %s: full=%v streaming=%v", k, fullLive, streamLive)
		}
	}
	// Verify export_test.go hook kept lib.secret live in streaming mode.
	secretKey := facts.MakeKey(facts.KindFunc, "testmod/lib", "", "secret")
	if len(projStream.LiveUses(secretKey)) == 0 {
		t.Errorf("expected lib.secret to be live via export_test.go + lib_ext_test.go")
	}
	// Verify Release clears heavy fields while keeping package count.
	pkgCount := len(ldMeta.Pkgs)
	ldMeta.Release()
	if len(ldMeta.Pkgs) != pkgCount || len(ldMeta.Files) != 0 {
		t.Errorf("Release() mismatch: pkgs=%d (want %d) files=%d (want 0)", len(ldMeta.Pkgs), pkgCount, len(ldMeta.Files))
	}
}
