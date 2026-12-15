package dupes

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
)

func proj(files map[string]string) *facts.Project {
	p := &facts.Project{Files: map[string]*facts.FileFacts{}}
	for rel, src := range files {
		p.Files["/abs/"+rel] = &facts.FileFacts{
			Path: "/abs/" + rel, Rel: rel, Src: src, Loc: countNL(src),
		}
	}
	return p
}

func countNL(s string) int { return strings.Count(s, "\n") + 1 }

func twoCopies() map[string]string {
	body := "func calc(x int) int {\n" +
		"  if x > 0 {\n" +
		"    total := 0\n" +
		"    for i := 0; i < x; i++ {\n" +
		"      total = total + i * 2\n" +
		"    }\n" +
		"    return total\n" +
		"  }\n" +
		"  return -x\n" +
		"}\n"
	return map[string]string{
		"a/x.go": "package a\n\n" + strings.ReplaceAll(body, "calc", "calcA"),
		"b/y.go": "package b\n\n" + strings.ReplaceAll(body, "calc", "calcB"),
	}
}

func TestDetectFindsClone(t *testing.T) {
	res := Detect(proj(twoCopies()), Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 3, MinOccurrences: 2,
		IgnoreImports: true,
	})
	if res.Stats.CloneGroups == 0 {
		t.Fatalf("expected a clone group, got none (stats %+v)", res.Stats)
	}
	found := false
	for _, g := range res.Groups {
		if len(g.Instances) >= 2 {
			found = true
			if g.Fingerprint == "" {
				t.Error("group missing a fingerprint")
			}
		}
	}
	if !found {
		t.Errorf("no group with >=2 instances: %+v", res.Groups)
	}
}

func TestNoDuplicationInUniqueCode(t *testing.T) {
	res := Detect(proj(map[string]string{
		"a/x.go": "package a\n\nfunc X() int { return 1 }\n",
		"b/y.go": "package b\n\nfunc Y() string { return \"hi\" }\n",
	}), Options{Mode: ModeStrict, MinTokens: 25, MinLines: 4, MinOccurrences: 2})
	if res.Stats.CloneGroups != 0 {
		t.Errorf("unique code should yield no clones, got %d", res.Stats.CloneGroups)
	}
}

func TestDuplicationPercentagePositive(t *testing.T) {
	res := Detect(proj(twoCopies()), Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 3, MinOccurrences: 2,
	})
	if res.Stats.DuplicationPercentage <= 0 {
		t.Errorf("expected positive duplication percentage, got %v", res.Stats.DuplicationPercentage)
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	p := proj(twoCopies())
	res := Detect(p, Options{Mode: ModeMild, MinTokens: 15, MinLines: 3, MinOccurrences: 2})
	if res.Stats.CloneGroups == 0 {
		t.Skip("no clones to baseline")
	}
	b := &Baseline{Kind: "dupes", Entries: map[string]int{}}
	for _, g := range res.Groups {
		b.Entries[g.Fingerprint+":"+itoa(len(g.Instances))]++
	}
	res2 := Detect(p, Options{Mode: ModeMild, MinTokens: 15, MinLines: 3, MinOccurrences: 2})
	ApplyBaseline(res2, b)
	if res2.Stats.CloneGroups != 0 {
		t.Errorf("baseline should zero the groups, got %d", res2.Stats.CloneGroups)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestCloneRepeatedAcrossThreeFiles(t *testing.T) {
	block := "func work() int {\n" +
		"  a := 10\n" +
		"  b := 20\n" +
		"  c := a + b\n" +
		"  for i := 0; i < c; i++ {\n" +
		"    a += i\n" +
		"  }\n" +
		"  return a\n" +
		"}\n"
	p := proj(map[string]string{
		"f1.go": "package f1\n\n" + block,
		"f2.go": "package f2\n\n" + block,
		"f3.go": "package f3\n\n" + block,
	})
	res := Detect(p, Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 4, MinOccurrences: 2,
	})
	if len(res.Groups) == 0 {
		t.Fatalf("expected clone groups, got 0")
	}
	found3 := false
	for _, g := range res.Groups {
		if len(g.Instances) == 3 {
			found3 = true
			break
		}
	}
	if !found3 {
		t.Errorf("expected a group with 3 instances, got groups: %+v", res.Groups)
	}
}

func TestSkipLocalIgnoresSameFileClones(t *testing.T) {
	localBlock := "func helperA(x int, y int) (int, error) {\n" +
		"  switch x {\n" +
		"  case 1:\n" +
		"    return y + 10, nil\n" +
		"  case 2:\n" +
		"    return y + 20, nil\n" +
		"  default:\n" +
		"    return 0, nil\n" +
		"  }\n" +
		"}\n"
	localBlock2 := "func helperB(x int, y int) (int, error) {\n" +
		"  switch x {\n" +
		"  case 1:\n" +
		"    return y + 10, nil\n" +
		"  case 2:\n" +
		"    return y + 20, nil\n" +
		"  default:\n" +
		"    return 0, nil\n" +
		"  }\n" +
		"}\n"
	crossBlock := "func crossRun() int {\n" +
		"  var arr [10]int\n" +
		"  for idx := 0; idx < 10; idx++ {\n" +
		"    arr[idx] = idx * idx\n" +
		"  }\n" +
		"  return arr[0]\n" +
		"}\n"

	p := proj(map[string]string{
		"local.go":  "package local\n\n" + localBlock + "\n" + localBlock2,
		"cross1.go": "package cross\n\n" + crossBlock,
		"cross2.go": "package cross\n\n" + crossBlock,
	})

	// With SkipLocal: false, both local clone and cross-file clone are reported.
	resAll := Detect(p, Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 4, MinOccurrences: 2, SkipLocal: false,
	})
	var hasLocal bool
	for _, g := range resAll.Groups {
		for _, in := range g.Instances {
			if in.Path == "local.go" {
				hasLocal = true
			}
		}
	}
	if !hasLocal {
		t.Fatalf("expected local.go to have a clone group when SkipLocal is false")
	}

	// With SkipLocal: true, only the cross-file clone should be reported, not the same-file one.
	// With SkipLocal: true, only the cross-file clone should be reported, not the same-file one.
	res := Detect(p, Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 4, MinOccurrences: 2, SkipLocal: true,
	})
	for _, g := range res.Groups {
		for _, in := range g.Instances {
			if in.Path == "local.go" {
				t.Errorf("group with instance in local.go should have been skipped by SkipLocal: %+v", g)
			}
		}
	}
	if len(res.Groups) != 1 {
		t.Fatalf("expected 1 cross-file group, got %d", len(res.Groups))
	}
}

func TestModeStrictVsMild(t *testing.T) {
	fn1 := "func computeAlpha(first int) int {\n" +
		"  acc := 0\n" +
		"  for idx := 0; idx < first; idx++ {\n" +
		"    acc = acc + idx * 7\n" +
		"  }\n" +
		"  return acc\n" +
		"}\n"
	fn2 := "func computeBeta(second int) int {\n" +
		"  total := 0\n" +
		"  for count := 0; count < second; count++ {\n" +
		"    total = total + count * 7\n" +
		"  }\n" +
		"  return total\n" +
		"}\n"

	p := proj(map[string]string{
		"a.go": "package a\n\n" + fn1,
		"b.go": "package b\n\n" + fn2,
	})

	// In ModeStrict, identifiers are distinct so no clone is found.
	resStrict := Detect(p, Options{
		Mode: ModeStrict, MinTokens: 15, MinLines: 4, MinOccurrences: 2,
	})
	if len(resStrict.Groups) != 0 {
		t.Errorf("expected 0 groups in ModeStrict, got %d", len(resStrict.Groups))
	}

	// In ModeMild, identifier names are normalized so clone IS found.
	resMild := Detect(p, Options{
		Mode: ModeMild, MinTokens: 15, MinLines: 4, MinOccurrences: 2,
	})
	if len(resMild.Groups) == 0 {
		t.Errorf("expected clone group in ModeMild, got 0")
	}
}

func TestDivergedCloneSiblings(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules["diverged-clone-sibling"] = string(config.Warn)
	groups := []Group{
		{
			Fingerprint: "dup:abc123",
			Lines:       12,
			Tokens:      60,
			Instances: []Instance{
				{Path: "a.go", StartLine: 10, EndLine: 21},
				{Path: "b.go", StartLine: 30, EndLine: 41},
			},
		},
	}
	changed := map[string]bool{"a.go": true}
	findings := DivergedCloneSiblings(groups, changed, cfg)
	if len(findings) != 1 {
		t.Fatalf("expected 1 diverged-clone-sibling finding, got %d", len(findings))
	}
	if findings[0].Path != "a.go" || findings[0].Kind != "diverged-clone-sibling" {
		t.Errorf("unexpected finding: %+v", findings[0])
	}

	// When both siblings are updated in the same diff, no finding is emitted.
	bothChanged := map[string]bool{"a.go": true, "b.go": true}
	if got := DivergedCloneSiblings(groups, bothChanged, cfg); len(got) != 0 {
		t.Errorf("expected 0 findings when all siblings changed, got %d", len(got))
	}
}

func TestSuffixArrayMatchesNaive(t *testing.T) {
	naiveSA := func(s []tok) []int {
		n := len(s)
		if n == 0 {
			return nil
		}
		sa := make([]int, n)
		for i := range sa {
			sa[i] = i
		}
		sort.Slice(sa, func(i, j int) bool {
			a, b := sa[i], sa[j]
			for a < n && b < n {
				if s[a].norm != s[b].norm {
					return s[a].norm < s[b].norm
				}
				a++
				b++
			}
			return a == n && b < n
		})
		return sa
	}

	makeToks := func(vals ...uint64) []tok {
		out := make([]tok, len(vals))
		for i, v := range vals {
			out[i] = tok{norm: v}
		}
		return out
	}

	cases := [][]tok{
		nil,
		makeToks(42),
		makeToks(5, 5),
		makeToks(5, 5, 5, 5, 5, 5, 5),
		makeToks(9, 8, 7, 6, 5, 4, 3, 2, 1),
		makeToks(1, 2, 1, 2, 1, 2, 1, 2, 1),
		makeToks(1<<62, 3, 1<<62, 3, 1, 1<<62),
	}

	rng := rand.New(rand.NewSource(12345))
	for _, alpha := range []int{2, 4, 16, 200} {
		for tc := 0; tc < 25; tc++ {
			n := rng.Intn(80) + 1
			s := make([]tok, n)
			for i := range s {
				s[i] = tok{norm: uint64(rng.Intn(alpha)) + 10}
			}
			cases = append(cases, s)
		}
	}

	for ci, s := range cases {
		got := suffixArray(s)
		want := naiveSA(s)
		if len(got) != len(want) {
			t.Fatalf("case %d: len mismatch got=%d want=%d", ci, len(got), len(want))
		}
		for i := range want {
			if int(got[i]) != want[i] {
				t.Fatalf("case %d (n=%d): mismatch at %d: got=%v want=%v", ci, len(s), i, got, want)
			}
		}
	}
}

// orderValidators is the issue #14 repro: validateA and validateB are
// identical, validateC shares their first four checks. The functions span
// lines 12-29, 31-48, 50-64 and 66-69.
const orderValidators = `package main

import "fmt"

type order struct {
	id     string
	items  []string
	total  float64
	status string
}

func validateA(o order) error {
	if o.id == "" {
		return fmt.Errorf("missing id")
	}
	if len(o.items) == 0 {
		return fmt.Errorf("order %s has no items", o.id)
	}
	if o.total <= 0 {
		return fmt.Errorf("order %s has invalid total %f", o.id, o.total)
	}
	if o.status != "open" && o.status != "paid" {
		return fmt.Errorf("order %s has bad status %q", o.id, o.status)
	}
	fmt.Println("validated", o.id, len(o.items), o.total)
	fmt.Println("status", o.status, "items", o.items)
	fmt.Println("done validating", o.id)
	return nil
}

func validateB(o order) error {
	if o.id == "" {
		return fmt.Errorf("missing id")
	}
	if len(o.items) == 0 {
		return fmt.Errorf("order %s has no items", o.id)
	}
	if o.total <= 0 {
		return fmt.Errorf("order %s has invalid total %f", o.id, o.total)
	}
	if o.status != "open" && o.status != "paid" {
		return fmt.Errorf("order %s has bad status %q", o.id, o.status)
	}
	fmt.Println("validated", o.id, len(o.items), o.total)
	fmt.Println("status", o.status, "items", o.items)
	fmt.Println("done validating", o.id)
	return nil
}

func validateC(o order) error {
	if o.id == "" {
		return fmt.Errorf("missing id")
	}
	if len(o.items) == 0 {
		return fmt.Errorf("order %s has no items", o.id)
	}
	if o.total <= 0 {
		return fmt.Errorf("order %s has invalid total %f", o.id, o.total)
	}
	if o.status != "open" && o.status != "paid" {
		return fmt.Errorf("order %s has bad status %q", o.id, o.status)
	}
	return nil
}

func main() {
	o := order{id: "1", items: []string{"x"}, total: 1, status: "open"}
	fmt.Println(validateA(o), validateB(o), validateC(o))
}
`

func cloneRanges(groups []Group) []string {
	var out []string
	for _, g := range groups {
		var r []string
		for _, in := range g.Instances {
			r = append(r, fmt.Sprintf("%s:%d-%d", in.Path, in.StartLine, in.EndLine))
		}
		out = append(out, strings.Join(r, " "))
	}
	return out
}

func TestClonesStayInsideDeclarations(t *testing.T) {
	res := Detect(proj(map[string]string{"main.go": orderValidators}), DefaultOptions())
	funcs := [][2]int{{12, 29}, {31, 48}, {50, 64}, {66, 69}}
	for _, g := range res.Groups {
		for _, in := range g.Instances {
			inside := false
			for _, f := range funcs {
				inside = inside || (f[0] <= in.StartLine && in.EndLine <= f[1])
			}
			if !inside {
				t.Errorf("instance %d-%d crosses a declaration boundary", in.StartLine, in.EndLine)
			}
		}
	}
	got := strings.Join(cloneRanges(res.Groups), " | ")
	want := "main.go:12-24 main.go:31-43 main.go:50-62 | main.go:25-29 main.go:44-48"
	if got != want {
		t.Errorf("groups:\n got  %s\n want %s", got, want)
	}
}

func TestSubsumedGroupsDropped(t *testing.T) {
	var b strings.Builder
	b.WriteString("package p\n\nfunc walk(c *cyc, expr ast.Expr) {\n\tswitch x := expr.(type) {\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "\tcase *ast.T%d:\n\t\tc.walk(x.X)\n", i)
	}
	b.WriteString("\tcase *ast.IndexExpr:\n\t\tc.walk(x.X)\n\t\tc.walk(x.Index)\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "\tcase *ast.U%d:\n\t\tc.walk(x.X)\n", i)
	}
	b.WriteString("\t}\n}\n")
	res := Detect(proj(map[string]string{"a.go": b.String()}), DefaultOptions())
	if len(res.Groups) == 0 {
		t.Fatal("expected clone groups in the repeated cases")
	}
	for gi, g := range res.Groups {
		for hi, h := range res.Groups {
			if h.Tokens <= g.Tokens || len(h.Instances) != len(g.Instances) {
				continue
			}
			inside := true
			for i, in := range g.Instances {
				out := h.Instances[i]
				inside = inside && out.Path == in.Path && out.StartLine <= in.StartLine && in.EndLine <= out.EndLine
			}
			if inside {
				t.Errorf("group %s lies inside group %s", cloneRanges(res.Groups)[gi], cloneRanges(res.Groups)[hi])
			}
		}
	}
}

func TestCombinedReportListsEveryInstance(t *testing.T) {
	res := Detect(proj(map[string]string{"main.go": orderValidators}), DefaultOptions())
	doc := res.Doc(0, false, false, 0)
	if len(doc.Findings) == 0 {
		t.Fatal("expected clone-group findings")
	}
	got, err := json.Marshal(doc.Findings[0].Extra["locations"])
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"end_line":24,"file":"main.go","start_line":12},{"end_line":43,"file":"main.go","start_line":31},{"end_line":62,"file":"main.go","start_line":50}]`
	if string(got) != want {
		t.Errorf("locations:\n got  %s\n want %s", got, want)
	}
}
