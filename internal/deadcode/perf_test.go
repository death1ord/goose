package deadcode

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"goose/internal/config"
	"goose/internal/facts"
	"goose/internal/graph"
	"goose/internal/loader"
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
	"encoding/json"
	"net/http"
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

type BadRW struct {
	mu sync.RWMutex
	v  int
}

func (b *BadRW) Set(v int) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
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

// 1. linear-search-in-loop (slices.Contains + nested loop)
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

// 2. slice-prepend-in-loop
func BadPrepend(xs []int) []int {
	var out []int
	for _, x := range xs {
		out = append([]int{x}, out...)
	}
	return out
}

// 3. slice-queue-shift (O(N^2) append shift + backing-array leak)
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

// 4. sort-in-loop
func BadSortInLoop(items []string, n int) {
	for i := 0; i < n; i++ {
		sort.Strings(items)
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

// 12. lock-held-across-io + good lock
func BadLockIO(mu *sync.Mutex, url string) {
	mu.Lock()
	defer mu.Unlock()
	_, _ = http.Get(url)
	time.Sleep(time.Millisecond)
}

func GoodLockFast(mu *sync.Mutex, dst *int) {
	mu.Lock()
	*dst++
	mu.Unlock()
	time.Sleep(time.Millisecond)
}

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

// 14. reflect-equal-comparable
func BadReflectEqual(a, b SmallItem, sa, sb []int) bool {
	return reflect.DeepEqual(a, b) && reflect.DeepEqual(sa, sb)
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
	var gr GoodRW
	gr.Set(1)
	_ = gr.Get()
	_ = BadLinearSearch([]string{"a"}, []string{"a"})
	_ = BadPrepend([]int{1, 2})
	_ = BadQueue([]int{1})
	_ = BadQueueShift([]int{1})
	BadSortInLoop([]string{"b", "a"}, 2)
	_ = BadSortForMin([]int{3, 1, 2})
	_ = BadStringConcat([]string{"a", "b"})
	_ = GoodStringBuilder([]string{"a", "b"})
	_ = BadCompileInLoop([]string{"abc"})
	_ = GoodPrecompiledRegexp([]string{"abc"})
	_, _ = BadUnprealloc([]int{1, 2})
	_ = BadBytesConvInLoop([][]byte{[]byte("ok")})
	var p sync.Pool
	BadSyncPool(&p, &bytes.Buffer{})
	GoodSyncPool(&p, &bytes.Buffer{})
	_ = BadRangeValCopy([]BigStruct{{}})
	_ = GenericBox[int]{A: true, V: 1, B: false}
	_ = GenericRange([]int{1, 2})
	var mu sync.Mutex
	BadLockIO(&mu, "http://example.com")
	n := 0
	GoodLockFast(&mu, &n)
	BadUnboundedGo([]int{1})
	GoodBoundedGo([]int{1})
	_ = BadReflectEqual(SmallItem{}, SmallItem{}, []int{1}, []int{1})
	_ = BadFib(5)
	_ = GoodMemoFib(5, map[int]int{})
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
	}

	for _, want := range allPerfRules {
		if len(byKind[want]) == 0 {
			t.Errorf("expected finding for optimization rule %q, got none (all findings: %v)", want, byKind)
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
		{"unbounded-goroutine-loop", "GoodBoundedGo"},
		{"exponential-recursion", "GoodMemoFib"},
		{"rwmutex-never-rlocked", "GoodRW"},
	} {
		for _, gotSym := range byKind[bad.kind] {
			if gotSym == bad.sym {
				t.Errorf("false positive on %s for %s", bad.kind, bad.sym)
			}
		}
	}
}
