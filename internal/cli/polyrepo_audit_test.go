package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/death1ord/goose/internal/config"
)

func TestAuditBaseSnapshotWithRelativePolyrepoReplace(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs go and git")
	}
	parent := t.TempDir()
	sibDir := filepath.Join(parent, "sibling")
	repoDir := filepath.Join(parent, "svc")
	for _, d := range []string{sibDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, rel, body string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(sibDir, "go.mod", "module example.com/sibling\n\ngo 1.24\n")
	write(sibDir, "sib.go", "package sibling\n\nfunc Hello() string { return \"hi\" }\n")

	gitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	gitCmd("init", "-b", "main")
	write(repoDir, "go.mod", "module example.com/svc\n\ngo 1.24\n\nrequire example.com/sibling v0.0.0\n\nreplace example.com/sibling => ../sibling\n")
	write(repoDir, "main.go", "package main\n\nimport \"example.com/sibling\"\n\nfunc preExistingDead() {}\nfunc main() { _ = sibling.Hello() }\n")
	gitCmd("add", ".")
	gitCmd("commit", "-q", "-m", "base")
	gitCmd("checkout", "-q", "-b", "feat")
	// Touch main.go without introducing new dead code; preExistingDead should be inherited, NOT introduced.
	write(repoDir, "main.go", "package main\n\nimport \"example.com/sibling\"\n\nfunc preExistingDead() {}\nfunc main() { _ = sibling.Hello() + \"!\" }\n")

	out, code := executeCapturedCLI(context.Background(), []string{"audit", "--root", repoDir, "--base", "main", "--format", "json"})
	if code != 0 {
		t.Fatalf("expected audit exit 0 (inherited finding only), got code=%d:\n%s", code, out)
	}
	if strings.Contains(out, `"base_snapshot_skipped": true`) {
		t.Errorf("base snapshot must succeed with relative ../sibling replace:\n%s", out)
	}
	if !strings.Contains(out, `"dead_code_inherited": 1`) || !strings.Contains(out, `"dead_code_introduced": 0`) {
		t.Errorf("expected 1 inherited and 0 introduced dead code findings:\n%s", out)
	}
}

func TestWeakenedTestsExternalSkipAndAssertions(t *testing.T) {
	cfg := config.Defaults()
	// Adding pagination query.Skip(10) and migrating t.Errorf to cmp.Diff must NOT trigger weakened-tests.
	fd := &fileDiffLines{
		removed: []string{
			"\tif got != want { t.Errorf(\"mismatch\") }",
		},
		added: []numberedLine{
			{line: 10, text: "\tq := db.Query().Skip(10)"},
			{line: 11, text: "\tif diff := cmp.Diff(want, got); diff != \"\" { panic(diff) }"},
		},
	}
	if fs := checkWeakenedTests(cfg, "repo_test.go", fd); len(fs) != 0 {
		t.Errorf("unexpected weakened-tests FP on query.Skip + cmp.Diff: %+v", fs)
	}
	// Guarded `if testing.Short() { t.Skip(...) }` must NOT trigger weakened-tests.
	fdShort := &fileDiffLines{
		added: []numberedLine{
			{line: 10, text: "\tif testing.Short() {"},
			{line: 11, text: "\t\tt.Skip(\"integration test\")"},
		},
	}
	if fs := checkWeakenedTests(cfg, "repo_test.go", fdShort); len(fs) != 0 {
		t.Errorf("unexpected weakened-tests FP on testing.Short() skip: %+v", fs)
	}
	// Real unguarded t.Skip must still be caught.
	fdSkip := &fileDiffLines{
		added: []numberedLine{
			{line: 5, text: "\tt.Skip(\"flaky\")"},
		},
	}
	if fs := checkWeakenedTests(cfg, "repo_test.go", fdSkip); len(fs) != 1 {
		t.Errorf("expected real t.Skip to trigger weakened-tests, got %+v", fs)
	}
}
