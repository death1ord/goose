package deadcode

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/graph"
	"github.com/death1ord/goose/internal/loader"
)

func TestAlgorithmicAndDataStructureOptimizationChecks(t *testing.T) {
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

	write("go.mod", "module example.com/perfcheck\n\ngo 1.24\n")
	write("main.go", `package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type BigStruct struct {
	Data [32]int64
}

type SmallItem struct {
	ID   int
	Name string
}

type TreeNode struct {
	Val   int
	Left  *TreeNode
	Right *TreeNode
}

type BadRW struct {
	mu sync.RWMutex
	v  int
}

func (b *BadRW) Set(v int) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

type EmbeddedBadRW struct {
	sync.RWMutex
	v int
}

func (b *EmbeddedBadRW) Set(v int) {
	b.Lock()
	b.v = v
	b.Unlock()
}

type EmbeddedGoodRW struct {
	sync.RWMutex
	v int
}

func (g *EmbeddedGoodRW) Set(v int) {
	g.Lock()
	g.v = v
	g.Unlock()
}

func (g *EmbeddedGoodRW) Get() int {
	g.RLock()
	defer g.RUnlock()
	return g.v
}

type GoodRW struct {
	mu sync.RWMutex
	v  int
}

func (g *GoodRW) Set(v int) {
	g.mu.Lock()
	g.v = v
	g.mu.Unlock()
}

func (g *GoodRW) Get() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.v
}

// 1. linear-search-in-loop (slices.Contains + nested range + nested indexed for)
func BadLinearSearch(a, b []string) int {
	hits := 0
	for _, x := range a {
		if slices.Contains(b, x) {
			hits++
		}
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				hits++
			}
		}
	}
	return hits
}

func BadIndexedLinearSearch(a, b []string) int {
	hits := 0
	for i := 0; i < len(a); i++ {
		for j := 0; j < len(b); j++ {
			if a[i] == b[j] {
				hits++
				break
			}
		}
	}
	return hits
}

func BadMixedIndexRangeSearch(a, b []string) int {
	hits := 0
	for i := 0; i < len(a); i++ {
		for _, y := range b {
			if a[i] == y {
				hits++
				break
			}
		}
	}
	return hits
}

func BadContainsFuncInLoop(a, b []string) int {
	hits := 0
	for _, x := range a {
		if slices.ContainsFunc(b, func(y string) bool { return y == x }) {
			hits++
		}
	}
	return hits
}

// 2. slice-prepend-in-loop
func BadPrepend(xs []int) []int {
	var out []int
	for _, x := range xs {
		out = append([]int{x}, out...)
	}
	return out
}

type SliceHolder struct {
	Items []int
}

func BadPrependFieldInLoop(h *SliceHolder, xs []int) {
	for _, x := range xs {
		h.Items = append([]int{x}, h.Items...)
	}
}

// 3. slice-queue-shift (O(N^2) shift, copy shift, backing-array leak, ptr drain vs zeroed pop)
func BadQueue(q []int) int {
	total := 0
	for len(q) > 0 {
		v := q[0]
		q = q[1:]
		if v > 10 {
			q = append(q, v-10)
		}
		total += v
	}
	return total
}

func BadQueueShift(q []int) int {
	total := 0
	for len(q) > 0 {
		total += q[0]
		q = append(q[:0], q[1:]...)
	}
	return total
}

func BadQueueCopyShift(q []int) int {
	total := 0
	for len(q) > 0 {
		total += q[0]
		copy(q, q[1:])
		q = q[:len(q)-1]
	}
	return total
}

func BadQueuePtrDrain(q []*SmallItem) int {
	total := 0
	for len(q) > 0 {
		it := q[0]
		q = q[1:]
		if it != nil {
			total += it.ID
		}
	}
	return total
}

func GoodZeroedQueuePop(q []*SmallItem) int {
	total := 0
	for len(q) > 0 {
		it := q[0]
		q[0] = nil
		q = q[1:]
		if it != nil {
			total += it.ID
		}
	}
	return total
}

// 4. sort-in-loop
func BadSortInLoop(items []string, n int) {
	for i := 0; i < n; i++ {
		sort.Strings(items)
	}
}

func BadSortFieldInLoop(h *SliceHolder, n int) {
	for i := 0; i < n; i++ {
		sort.Ints(h.Items)
	}
}

// 5. sort-for-extremum
func BadSortForMin(vals []int) int {
	slices.Sort(vals)
	return vals[0]
}

// 6. string-concat-in-loop + good strings.Builder
func BadStringConcat(parts []string) string {
	s := ""
	for _, p := range parts {
		s += p
	}
	return s
}

func BadRightHandStringConcat(parts []string) string {
	s := ""
	for _, p := range parts {
		s = p + s
	}
	return s
}

func GoodStringBuilder(parts []string) string {
	var sb strings.Builder
	for _, p := range parts {
		sb.WriteString(p)
	}
	return sb.String()
}

// 7. compile-in-loop + good precompiled regexp
var precompiledRe = regexp.MustCompile("^[a-z]+$")

func BadCompileInLoop(lines []string) int {
	n := 0
	for _, l := range lines {
		re := regexp.MustCompile("^[a-z]+$")
		if re.MatchString(l) {
			n++
		}
	}
	return n
}

func BadCompileInIfInit(lines []string) int {
	n := 0
	for _, l := range lines {
		if ok, _ := regexp.MatchString("^[a-z]+$", l); ok {
			n++
		}
	}
	return n
}

func GoodPrecompiledRegexp(lines []string) int {
	n := 0
	for _, l := range lines {
		if precompiledRe.MatchString(l) {
			n++
		}
	}
	return n
}

// 8. unpreallocated-collection
func BadUnprealloc(src []int) ([]int, map[int]int) {
	var out []int
	for _, x := range src {
		out = append(out, x*2)
	}
	m := make(map[int]int)
	for i, x := range src {
		m[i] = x
	}
	return out, m
}

// 9. bytes-string-conv-in-loop
func BadBytesConvInLoop(chunks [][]byte) int {
	n := 0
	for _, c := range chunks {
		if strings.Contains(string(c), "ok") {
			n++
		}
	}
	return n
}

// 10. bad-sync-pool (non-pointer Put + uncapped bytes.Buffer Put) + good pool
func BadSyncPool(p *sync.Pool, buf *bytes.Buffer) {
	p.Put(SmallItem{ID: 1})
	p.Put(buf)
}

func GoodSyncPool(p *sync.Pool, buf *bytes.Buffer) {
	if buf.Cap() <= 64*1024 {
		p.Put(buf)
	}
}

func BadPoolUnrelatedCap(p *sync.Pool, buf *bytes.Buffer, other []int) int {
	n := cap(other)
	p.Put(buf)
	return n
}

// 11. range-val-copy (plus generic type-param safety regression test)
type GenericBox[T any] struct {
	A bool
	V T
	B bool
}

func GenericRange[T any](items []T) int {
	n := 0
	for _, it := range items {
		_ = it
		n++
	}
	return n
}

func BadRangeValCopy(items []BigStruct) int64 {
	var total int64
	for _, it := range items {
		total += it.Data[0]
	}
	return total
}

func BadMapRangeValCopy(m map[string]BigStruct) int64 {
	var total int64
	for _, it := range m {
		total += it.Data[0]
	}
	return total
}

// 12. lock-held-across-io + good lock
func BadLockIO(mu *sync.Mutex, url string) {
	mu.Lock()
	defer mu.Unlock()
	_, _ = http.Get(url)
	time.Sleep(time.Millisecond)
}

func BadLockDiskIO(mu *sync.Mutex) []byte {
	mu.Lock()
	defer mu.Unlock()
	b, _ := os.ReadFile("x")
	return b
}

func GoodLockFast(mu *sync.Mutex, dst *int) {
	mu.Lock()
	*dst++
	mu.Unlock()
	time.Sleep(time.Millisecond)
}

func GoodEarlyUnlockBeforeIO(mu *sync.Mutex, url string, cond bool) {
	mu.Lock()
	defer mu.Unlock()
	if cond {
		mu.Unlock()
		_, _ = http.Get(url)
		mu.Lock()
		return
	}
}

func GoodBothBranchesUnlockBeforeIO(mu *sync.Mutex, url string, cond bool) {
	mu.Lock()
	if cond {
		mu.Unlock()
	} else {
		mu.Unlock()
	}
	_, _ = http.Get(url)
}

func BadNestedTwoMutexesIO(mu1, mu2 *sync.Mutex, url string) {
	mu1.Lock()
	mu2.Lock()
	mu2.Unlock()
	_, _ = http.Get(url)
	mu1.Unlock()
}

func BadIndirectSQLSprintf(db *sql.DB, id string) {
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	_, _ = db.Query(q)
}

func BadHTTPStatusCodeReturn(url string) int {
	resp, err := http.Get(url)
	if err != nil {
		return 0
	}
	return resp.StatusCode
}

type PositionalPair struct {
	A int
	B int
}

func MakePositionalPair() PositionalPair { return PositionalPair{1, 2} }

// 13. unbounded-goroutine-loop + good bounded
func BadUnboundedGo(xs []int) {
	for _, x := range xs {
		go func(v int) { _ = v }(x)
	}
}

func GoodBoundedGo(xs []int) {
	sem := make(chan struct{}, 4)
	for _, x := range xs {
		sem <- struct{}{}
		go func(v int) {
			defer func() { <-sem }()
			_ = v
		}(x)
	}
}

// 14. reflect-equal-comparable (must NOT flag pointers or structs with pointer fields!)
func BadReflectEqual(a, b SmallItem, sa, sb []int) bool {
	return reflect.DeepEqual(a, b) && reflect.DeepEqual(sa, sb)
}

type StructWithPtr struct {
	ID  int
	Ref *SmallItem
}

func GoodReflectEqualPointers(p1, p2 *SmallItem, s1, s2 StructWithPtr, ps1, ps2 []*SmallItem) bool {
	return reflect.DeepEqual(p1, p2) && reflect.DeepEqual(s1, s2) && reflect.DeepEqual(ps1, ps2)
}

// 15. exponential-recursion
func BadFib(n int) int {
	if n <= 1 {
		return n
	}
	return BadFib(n-1) + BadFib(n-2)
}

func GoodMemoFib(n int, memo map[int]int) int {
	if n <= 1 {
		return n
	}
	if v, ok := memo[n]; ok {
		return v
	}
	memo[n] = GoodMemoFib(n-1, memo) + GoodMemoFib(n-2, memo)
	return memo[n]
}

func GoodTreeDFS(n *TreeNode) int {
	if n == nil {
		return 0
	}
	return 1 + GoodTreeDFS(n.Left) + GoodTreeDFS(n.Right)
}

func BadSplitVarFib(n int) int {
	if n <= 1 {
		return n
	}
	a := BadSplitVarFib(n - 1)
	b := BadSplitVarFib(n - 2)
	return a + b
}

type FibSolver struct{}

func (s *FibSolver) BadMethodFib(n int) int {
	if n <= 1 {
		return n
	}
	return s.BadMethodFib(n-1) + s.BadMethodFib(n-2)
}

// 16. json-roundtrip-clone
func BadJSONClone(in SmallItem) SmallItem {
	raw, _ := json.Marshal(in)
	var out SmallItem
	_ = json.Unmarshal(raw, &out)
	return out
}

// 17. map-bool-set
func BadMapBoolSet(xs []string) int {
	seen := map[string]bool{}
	for _, x := range xs {
		seen[x] = true
	}
	return len(seen)
}

func main() {
	var br BadRW
	br.Set(1)
	var ebr EmbeddedBadRW
	ebr.Set(1)
	var egr EmbeddedGoodRW
	egr.Set(1)
	_ = egr.Get()
	var gr GoodRW
	gr.Set(1)
	_ = gr.Get()
	_ = BadLinearSearch([]string{"a"}, []string{"a"})
	_ = BadIndexedLinearSearch([]string{"a"}, []string{"a"})
	_ = BadMixedIndexRangeSearch([]string{"a"}, []string{"a"})
	_ = BadContainsFuncInLoop([]string{"a"}, []string{"a"})
	_ = BadPrepend([]int{1, 2})
	sh := &SliceHolder{Items: []int{2, 1}}
	BadPrependFieldInLoop(sh, []int{1})
	BadSortFieldInLoop(sh, 2)
	_ = BadRightHandStringConcat([]string{"a", "b"})
	_ = BadMapRangeValCopy(map[string]BigStruct{"a": {}})
	var mu2 sync.Mutex
	GoodBothBranchesUnlockBeforeIO(&mu2, "http://example.com", true)
	BadNestedTwoMutexesIO(&mu2, &sync.Mutex{}, "http://example.com")
	BadIndirectSQLSprintf(nil, "1")
	_ = GoodReflectEqualPointers(&SmallItem{}, &SmallItem{}, StructWithPtr{}, StructWithPtr{}, nil, nil)
	_ = BadQueue([]int{1})
	_ = BadQueueShift([]int{1})
	_ = BadQueueCopyShift([]int{1})
	_ = BadQueuePtrDrain([]*SmallItem{{ID: 1}})
	_ = GoodZeroedQueuePop([]*SmallItem{{ID: 1}})
	BadSortInLoop([]string{"b", "a"}, 2)
	_ = BadSortForMin([]int{3, 1, 2})
	_ = BadStringConcat([]string{"a", "b"})
	_ = GoodStringBuilder([]string{"a", "b"})
	_ = BadCompileInLoop([]string{"abc"})
	_ = BadCompileInIfInit([]string{"abc"})
	_ = GoodPrecompiledRegexp([]string{"abc"})
	_, _ = BadUnprealloc([]int{1, 2})
	_ = BadBytesConvInLoop([][]byte{[]byte("ok")})
	var p sync.Pool
	BadSyncPool(&p, &bytes.Buffer{})
	GoodSyncPool(&p, &bytes.Buffer{})
	_ = BadPoolUnrelatedCap(&p, &bytes.Buffer{}, []int{1})
	_ = BadRangeValCopy([]BigStruct{{}})
	_ = GenericBox[int]{A: true, V: 1, B: false}
	_ = GenericRange([]int{1, 2})
	var mu sync.Mutex
	BadLockIO(&mu, "http://example.com")
	_ = BadLockDiskIO(&mu)
	n := 0
	GoodLockFast(&mu, &n)
	GoodEarlyUnlockBeforeIO(&mu, "http://example.com", true)
	_ = BadHTTPStatusCodeReturn("http://example.com")
	_ = MakePositionalPair().A
	BadUnboundedGo([]int{1})
	GoodBoundedGo([]int{1})
	_ = BadReflectEqual(SmallItem{}, SmallItem{}, []int{1}, []int{1})
	_ = BadFib(5)
	_ = GoodMemoFib(5, map[int]int{})
	_ = GoodTreeDFS(&TreeNode{Val: 1})
	_ = BadSplitVarFib(5)
	var fs FibSolver
	_ = fs.BadMethodFib(5)
	_ = BadJSONClone(SmallItem{ID: 1})
	_ = BadMapBoolSet([]string{"a"})
}
`)

	cfg := config.Defaults()
	cfg.Root = dir
	allPerfRules := []string{
		"linear-search-in-loop",
		"slice-prepend-in-loop",
		"slice-queue-shift",
		"sort-in-loop",
		"sort-for-extremum",
		"string-concat-in-loop",
		"compile-in-loop",
		"unpreallocated-collection",
		"bytes-string-conv-in-loop",
		"bad-sync-pool",
		"range-val-copy",
		"rwmutex-never-rlocked",
		"lock-held-across-io",
		"unbounded-goroutine-loop",
		"reflect-equal-comparable",
		"exponential-recursion",
		"json-roundtrip-clone",
		"map-bool-set",
	}
	for _, r := range allPerfRules {
		cfg.Rules[r] = string(config.Warn)
	}
	cfg.Rules["struct-padding"] = string(config.Warn)
	cfg.Rules["security-sink"] = string(config.Warn)

	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: false})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(&Analysis{Proj: proj, Graph: g, Cfg: cfg})

	byKind := map[string][]string{}
	for _, f := range res.Findings {
		sym, _ := f.Extra["symbol"].(string)
		byKind[f.Kind] = append(byKind[f.Kind], sym)
		if msg, _ := f.Extra["message"].(string); f.Message != "" && msg == "" {
			t.Errorf("expected Extra[message] on finding %s (%s)", f.Kind, sym)
		}
	}

	for _, want := range allPerfRules {
		if len(byKind[want]) == 0 {
			t.Errorf("expected finding for optimization rule %q, got none (all findings: %v)", want, byKind)
		}
	}

	// Verify specific audit-v2 true positives were caught.
	hasSym := func(kind, sym string) bool {
		for _, s := range byKind[kind] {
			if s == sym {
				return true
			}
		}
		return false
	}
	for _, req := range []struct {
		kind string
		sym  string
	}{
		{"compile-in-loop", "BadCompileInIfInit"},
		{"linear-search-in-loop", "BadIndexedLinearSearch"},
		{"linear-search-in-loop", "BadMixedIndexRangeSearch"},
		{"linear-search-in-loop", "BadContainsFuncInLoop"},
		{"slice-queue-shift", "BadQueueCopyShift"},
		{"slice-queue-shift", "BadQueuePtrDrain"},
		{"lock-held-across-io", "BadLockDiskIO"},
		{"rwmutex-never-rlocked", "EmbeddedBadRW.RWMutex"},
		{"bad-sync-pool", "BadPoolUnrelatedCap"},
		{"exponential-recursion", "BadSplitVarFib"},
		{"exponential-recursion", "BadMethodFib"},
		{"unclosed-body", "BadHTTPStatusCodeReturn"},
		{"slice-prepend-in-loop", "BadPrependFieldInLoop"},
		{"sort-in-loop", "BadSortFieldInLoop"},
		{"string-concat-in-loop", "BadRightHandStringConcat"},
		{"range-val-copy", "BadMapRangeValCopy"},
		{"lock-held-across-io", "BadNestedTwoMutexesIO"},
		{"security-sink", "sql.Query"},
	} {
		if !hasSym(req.kind, req.sym) {
			t.Errorf("expected finding %s for %s, got %v", req.kind, req.sym, byKind[req.kind])
		}
	}

	// Verify safe counterparts did NOT false-positive.
	for _, bad := range []struct {
		kind string
		sym  string
	}{
		{"string-concat-in-loop", "GoodStringBuilder"},
		{"compile-in-loop", "GoodPrecompiledRegexp"},
		{"bad-sync-pool", "GoodSyncPool"},
		{"lock-held-across-io", "GoodLockFast"},
		{"lock-held-across-io", "GoodEarlyUnlockBeforeIO"},
		{"lock-held-across-io", "GoodBothBranchesUnlockBeforeIO"},
		{"reflect-equal-comparable", "GoodReflectEqualPointers"},
		{"unbounded-goroutine-loop", "GoodBoundedGo"},
		{"exponential-recursion", "GoodMemoFib"},
		{"exponential-recursion", "GoodTreeDFS"},
		{"slice-queue-shift", "GoodZeroedQueuePop"},
		{"rwmutex-never-rlocked", "GoodRW"},
		{"rwmutex-never-rlocked", "EmbeddedGoodRW.RWMutex"},
		{"unused-field", "B"},
	} {
		for _, gotSym := range byKind[bad.kind] {
			if gotSym == bad.sym {
				t.Errorf("false positive on %s for %s", bad.kind, bad.sym)
			}
		}
	}
}
