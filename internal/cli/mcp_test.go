package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/death1ord/goose/internal/config"
)

func TestMCPServerAndAllCommand(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/mcptest\n\ngo 1.24\n")
	write("main.go", `package main

func Used() int { return 42 }
func deadHelper() int { return 0 }

func main() {
	_ = Used()
}
`)

	// 1. Test default bare `goose` (runs all 4 engines without needing `all` or `--all`).
	outDefault, code := executeCapturedCLI(context.Background(), []string{"--root", dir, "--format", "json"})
	if code != 0 && code != 1 {
		t.Fatalf("bare goose failed with exit %d: %s", code, outDefault)
	}
	if !strings.Contains(outDefault, `"health_score"`) || !strings.Contains(outDefault, `"clone_groups"`) || !strings.Contains(outDefault, "deadHelper") {
		t.Errorf("expected default bare goose JSON output to include dead-code, health_score, and clone_groups; got:\n%s", outDefault)
	}

	// 2. Test newline-delimited MCP session: initialize, notification, ping, tools/list, tools/call.
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"goose_explain","arguments":{"topic":"context-leak"}}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"goose_check_all","arguments":{"root":%q}}}`, dir),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"goose_trace","arguments":{"root":%q,"target":"main.go:Used"}}}`, dir),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"goose_fix","arguments":{"root":%q,"dry_run":true}}}`, dir),
		`{"jsonrpc":"2.0","id":8,"method":"unknown/method"}`,
	}
	inBuf := bytes.NewBufferString(strings.Join(requests, "\n") + "\n")
	var outBuf bytes.Buffer
	if err := serveMCP(context.Background(), inBuf, &outBuf, dir); err != nil {
		t.Fatalf("serveMCP failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	// 8 requests had IDs (1 notification had no ID and must produce no response).
	if len(lines) != 8 {
		t.Fatalf("expected 8 JSON-RPC responses, got %d:\n%s", len(lines), outBuf.String())
	}

	// Verify tools/list (response index 2 -> id 3).
	if !strings.Contains(lines[2], `"goose_check_all"`) || !strings.Contains(lines[2], `"goose_fix"`) {
		t.Errorf("tools/list response missing expected tools: %s", lines[2])
	}
	// Verify goose_explain (response index 3 -> id 4).
	if !strings.Contains(lines[3], "CancelFunc") {
		t.Errorf("goose_explain response missing context-leak explanation: %s", lines[3])
	}
	// Verify goose_check_all (response index 4 -> id 5).
	if !strings.Contains(lines[4], "deadHelper") || !strings.Contains(lines[4], "health_score") {
		t.Errorf("goose_check_all response missing deadHelper or health_score: %s", lines[4])
	}
	// Verify unknown method error (response index 7 -> id 8).
	if !strings.Contains(lines[7], `"-32601"`) && !strings.Contains(lines[7], `-32601`) {
		t.Errorf("expected -32601 error for unknown method: %s", lines[7])
	}

	// 3. Test Content-Length framed MCP message.
	body := `{"jsonrpc":"2.0","id":99,"method":"ping"}`
	framedIn := bytes.NewBufferString(fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body))
	var framedOut bytes.Buffer
	if err := serveMCP(context.Background(), framedIn, &framedOut, dir); err != nil {
		t.Fatalf("serveMCP Content-Length failed: %v", err)
	}
	if !strings.HasPrefix(framedOut.String(), "Content-Length:") {
		t.Errorf("expected Content-Length framed response, got: %q", framedOut.String())
	}
	var dummy map[string]any
	parts := strings.SplitN(framedOut.String(), "\r\n\r\n", 2)
	if len(parts) != 2 || json.Unmarshal([]byte(parts[1]), &dummy) != nil {
		t.Errorf("invalid Content-Length framed JSON payload: %q", framedOut.String())
	}
}

func TestRegressionAuditHygieneSarifFixGuardAndOnlySkip(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, append([]string{"-C", dir}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}

	gitCmd("init", "-q", "-b", "main")
	gitCmd("config", "user.email", "test@example.com")
	gitCmd("config", "user.name", "Test")

	write("deps/ext/go.mod", "module example.com/ext\n\ngo 1.24\n")
	write("deps/ext/ext.go", "package ext\n\nfunc E() int { return 1 }\n")
	write("go.mod", "module example.com/regcli\n\ngo 1.24\n")
	write(".gooserc.json", `{"rules":{"added-dependency":"warn","added-suppression":"warn","weakened-tests":"warn","test-only-branch":"warn"}}`)
	write("main.go", "package main\n\nfunc Live() int { return 1 }\nfunc deadOne() {}\nfunc main() { _ = Live() }\n")
	write("main_test.go", "package main\n\nimport \"testing\"\n\nfunc TestLive(t *testing.T) {\n\tif Live() != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")
	gitCmd("add", ".")
	gitCmd("commit", "-q", "-m", "base")
	gitCmd("checkout", "-q", "-b", "feat")

	// 1. Bare --only / --skip and --sarif-file.
	sarifPath := filepath.Join(dir, "out.sarif")
	outOnly, code := executeCapturedCLI(context.Background(), []string{"--root", dir, "--only", "dead-code", "--format", "json", "--sarif-file", sarifPath})
	if code != 0 {
		t.Fatalf("bare --only dead-code failed: code=%d out=%s", code, outOnly)
	}
	if !strings.Contains(outOnly, "deadOne") || strings.Contains(outOnly, "health_score") {
		t.Errorf("bare --only dead-code did not isolate dead-code: %s", outOnly)
	}
	if _, serr := os.Stat(sarifPath); serr != nil {
		t.Errorf("expected --sarif-file %s to be written: %v", sarifPath, serr)
	}
	_ = os.Remove(sarifPath)

	// 2. Dirty worktree guard for fix --yes without --force.
	write("go.mod", "module example.com/regcli\n\ngo 1.24\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ./deps/ext\n")
	write("main.go", "package main\n\nimport (\n\t\"testing\"\n\t\"example.com/ext\"\n)\n\n// goose-ignore-next-line unused-unexported -- keep\nfunc sup() {}\nfunc Live() int {\n\tif testing.Testing() {\n\t\treturn 0\n\t}\n\treturn ext.E()\n}\nfunc main() { _ = Live() }\n")
	write("main_test.go", "package main\n\nimport \"testing\"\n\nfunc TestLive(t *testing.T) {\n\tt.Skip(\"skip\")\n}\n")

	outFix, fixCode := executeCapturedCLI(context.Background(), []string{"fix", "--root", dir, "--yes"})
	if fixCode != 2 || !strings.Contains(outFix, "uncommitted changes") {
		t.Errorf("expected fix --yes on dirty repo to exit 2, got code=%d out=%q", fixCode, outFix)
	}

	// 3. Audit diff hygiene rules: added-dependency, added-suppression, test-only-branch, weakened-tests.
	outAudit, auditCode := executeCapturedCLI(context.Background(), []string{"audit", "--root", dir, "--base", "main", "--format", "json"})
	if auditCode != 0 {
		t.Fatalf("expected warn-only audit exit 0, got %d: %s", auditCode, outAudit)
	}
	for _, want := range []string{`"verdict": "warn"`, "added-dependency", "added-suppression", "test-only-branch", "weakened-tests"} {
		if !strings.Contains(outAudit, want) {
			t.Errorf("audit output missing %q:\n%s", want, outAudit)
		}
	}

	// 4. MCP stdout/stderr separation: goose_trace must not leak "loaded config:".
	outTrace, traceCode := executeCapturedCLI(context.Background(), []string{"dead-code", "--quiet", "--root", dir, "--trace", "main.go:Live"})
	if traceCode != 0 || strings.Contains(outTrace, "loaded config:") || !strings.Contains(outTrace, "func Live") {
		t.Errorf("unexpected trace output (code=%d): %q", traceCode, outTrace)
	}
}

func TestExplainCoversAllCanonicalRules(t *testing.T) {
	for _, rule := range config.SortedRules() {
		if _, text, ok := lookupExplanation(rule); !ok || text == "" {
			t.Errorf("goose explain missing explanation for canonical rule %q", rule)
		}
	}
}

func TestUnknownSubcommandReturnsExit2(t *testing.T) {
	dir := t.TempDir()
	out, code := executeCapturedCLI(context.Background(), []string{"not-a-real-command", "--root", dir})
	if code != 2 || !strings.Contains(out, "unknown command") {
		t.Errorf("expected unknown subcommand to exit 2 with message, got code=%d out=%q", code, out)
	}
	helpOut, helpCode := executeCapturedCLI(context.Background(), []string{"help"})
	if helpCode != 0 || !strings.Contains(helpOut, "dead-code") {
		t.Errorf("expected `goose help` to print help and exit 0, got code=%d out=%q", helpCode, helpOut)
	}
}
