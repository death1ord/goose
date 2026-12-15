package pprof

import (
	"bytes"
	"path/filepath"
	"runtime"
	rpprof "runtime/pprof"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/report"
)

//go:noinline
func burnAllocForPprofTest() [][]byte {
	out := make([][]byte, 0, 64)
	for i := 0; i < 64; i++ {
		buf := make([]byte, 32*1024)
		buf[0] = byte(i)
		out = append(out, buf)
	}
	return out
}

func TestParseRealGoHeapProfileAndAnnotate(t *testing.T) {
	// Default MemProfileRate (512 KB) uses probabilistic exponential sampling,
	// which can occasionally record 0 samples for a 2 MB allocation on CI.
	// Sampling every allocation guarantees deterministic heap profile capture.
	oldRate := runtime.MemProfileRate
	runtime.MemProfileRate = 1
	kept := burnAllocForPprofTest()
	runtime.MemProfileRate = oldRate
	runtime.GC()
	defer runtime.KeepAlive(kept)

	var buf bytes.Buffer
	if err := rpprof.WriteHeapProfile(&buf); err != nil {
		t.Fatalf("WriteHeapProfile failed: %v", err)
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))

	prof, err := Parse(buf.Bytes(), root)
	if err != nil {
		t.Fatalf("Parse real heap profile failed: %v", err)
	}
	if prof.Total <= 0 {
		t.Fatalf("expected positive Total samples, got %d", prof.Total)
	}

	relPath := "internal/pprof/pprof_test.go"
	flat, cum, matched := prof.Hotness(relPath, "burnAllocForPprofTest", 0)
	if !matched || cum <= 0 {
		t.Fatalf("expected burnAllocForPprofTest to match real heap profile, got matched=%v flat=%.1f cum=%.1f (funcs=%v)",
			matched, flat, cum, prof.ByFunc)
	}

	f := &report.Finding{
		Kind:     "string-concat-in-loop",
		Rule:     "string-concat-in-loop",
		Path:     relPath,
		Line:     17,
		Message:  "String concat in loop",
		Severity: config.Warn,
		Extra:    map[string]any{"symbol": "burnAllocForPprofTest"},
	}
	cold := &report.Finding{
		Kind:     "string-concat-in-loop",
		Rule:     "string-concat-in-loop",
		Path:     relPath,
		Line:     1,
		Message:  "Cold sibling",
		Severity: config.Warn,
		Extra:    map[string]any{"symbol": "unrelatedColdFunction"},
	}
	prof.AnnotateFindings([]*report.Finding{f, cold}, 0.5)
	if f.Severity != config.Error {
		t.Errorf("expected hot-path Warn finding to escalate to Error, got %s", f.Severity)
	}
	if hot, _ := f.Extra["hot_path"].(bool); !hot {
		t.Errorf("expected hot_path=true in Extra, got %v", f.Extra)
	}
	if cold.Severity != config.Warn {
		t.Errorf("expected cold sibling in same file to stay Warn, got %s", cold.Severity)
	}
	if hot, _ := cold.Extra["hot_path"].(bool); hot {
		t.Errorf("cold sibling in same file must not inherit hot_path=true")
	}
}
