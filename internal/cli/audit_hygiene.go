package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/gitx"
	"github.com/death1ord/goose/internal/report"
)

var (
	diffHunkNewLineRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)
	suppressionLineRe = regexp.MustCompile(`//\s*(?:goose|fallow)-ignore-(?:next-line|file|start)\b`)
	testSkipCallRe    = regexp.MustCompile(`\b(?:t|b|tb|f|suite)\.(?:Skip|Skipf|SkipNow)\s*\(`)
	testAssertCallRe  = regexp.MustCompile(`\b(?:t\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)|(?:assert|require|qt|is|check|testutil)\.[A-Z]\w*|cmp\.Diff|Expect\s*\()`)
	testOnlyBranchRe  = regexp.MustCompile(`\b(?:testing\.Testing\s*\(|flag\.Lookup\s*\(\s*"test\.v"\s*\))`)
)

// collectAuditHygiene implements the git-diff PR hygiene rules:
// added-suppression, weakened-tests, test-only-branch, and added-dependency.
func collectAuditHygiene(repo gitx.Repo, cfg *config.Config, mergeBase string, changed []string, changedSet map[string]bool) []*report.Finding {
	wantSupp := cfg.RuleEnabled("added-suppression")
	wantWeak := cfg.RuleEnabled("weakened-tests")
	wantBranch := cfg.RuleEnabled("test-only-branch")
	wantDep := cfg.RuleEnabled("added-dependency")
	if !wantSupp && !wantWeak && !wantBranch && !wantDep {
		return nil
	}

	var out []*report.Finding
	if wantDep && changedSet["go.mod"] {
		out = append(out, checkAddedDependencies(repo, cfg, mergeBase)...)
	}

	if !wantSupp && !wantWeak && !wantBranch {
		return out
	}

	var goFiles []string
	for _, rel := range changed {
		if strings.HasSuffix(rel, ".go") {
			goFiles = append(goFiles, rel)
		}
	}
	if len(goFiles) == 0 {
		return out
	}

	diffText, _ := repo.DiffUnified(mergeBase, goFiles...)
	parsedDiffs := parseUnifiedDiffByFile(diffText)

	// Untracked changed .go files do not appear in `git diff <mergeBase>`; treat
	// all of their lines as added lines for added-suppression / test-only-branch.
	for _, rel := range goFiles {
		if _, seen := parsedDiffs[rel]; seen {
			continue
		}
		data, err := os.ReadFile(filepath.Join(cfg.Root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		fd := &fileDiffLines{}
		for i, line := range strings.Split(string(data), "\n") {
			fd.added = append(fd.added, numberedLine{line: i + 1, text: line})
		}
		parsedDiffs[rel] = fd
	}

	for _, rel := range goFiles {
		fd := parsedDiffs[rel]
		if fd == nil {
			continue
		}
		inTest := strings.HasSuffix(rel, "_test.go")
		if wantSupp {
			out = append(out, checkAddedSuppressions(cfg, rel, fd.added)...)
		}
		if wantWeak && inTest {
			out = append(out, checkWeakenedTests(cfg, rel, fd)...)
		}
		if wantBranch && !inTest {
			out = append(out, checkTestOnlyBranches(cfg, rel, fd.added)...)
		}
	}
	return out
}

type numberedLine struct {
	line int
	text string
}

type fileDiffLines struct {
	added   []numberedLine
	removed []string
}

func parseUnifiedDiffByFile(diffText string) map[string]*fileDiffLines {
	out := map[string]*fileDiffLines{}
	var cur *fileDiffLines
	curLine := 0
	for _, raw := range strings.Split(diffText, "\n") {
		switch {
		case strings.HasPrefix(raw, "+++ b/"):
			rel := filepath.ToSlash(strings.TrimPrefix(raw, "+++ b/"))
			cur = &fileDiffLines{}
			out[rel] = cur
		case strings.HasPrefix(raw, "+++ /dev/null"):
			cur = nil
		case strings.HasPrefix(raw, "@@ "):
			if m := diffHunkNewLineRe.FindStringSubmatch(raw); m != nil {
				curLine, _ = strconv.Atoi(m[1])
			}
		case cur == nil:
			continue
		case strings.HasPrefix(raw, "+") && !strings.HasPrefix(raw, "+++"):
			cur.added = append(cur.added, numberedLine{line: curLine, text: raw[1:]})
			curLine++
		case strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "---"):
			cur.removed = append(cur.removed, raw[1:])
		case strings.HasPrefix(raw, " "):
			curLine++
		}
	}
	return out
}

func checkAddedSuppressions(cfg *config.Config, rel string, added []numberedLine) []*report.Finding {
	sev := cfg.RuleSeverity("added-suppression", rel)
	if sev == config.Off {
		return nil
	}
	var out []*report.Finding
	occ := 0
	for _, nl := range added {
		if !suppressionLineRe.MatchString(nl.text) {
			continue
		}
		comment := strings.TrimSpace(nl.text)
		fp := report.Fingerprint("added-suppression", rel, comment, strconv.Itoa(occ))
		occ++
		out = append(out, &report.Finding{
			Kind: "added-suppression", Rule: "added-suppression",
			Path: rel, Line: nl.line, Col: 0,
			Message:  "New suppression comment added in diff: " + comment,
			Severity: sev,
			ID:       fp,
			Extra:    map[string]any{"comment": comment, "symbol": comment, "introduced": true},
		})
	}
	return out
}

func checkWeakenedTests(cfg *config.Config, rel string, fd *fileDiffLines) []*report.Finding {
	sev := cfg.RuleSeverity("weakened-tests", rel)
	if sev == config.Off {
		return nil
	}
	var out []*report.Finding
	skipOcc := 0
	addedAssertions := 0
	for i, nl := range fd.added {
		if testSkipCallRe.MatchString(nl.text) {
			// Guarded `if testing.Short() { t.Skip(...) }` is standard Go test hygiene, not weakening.
			guardedShort := strings.Contains(nl.text, "testing.Short()") ||
				(i > 0 && fd.added[i-1].line == nl.line-1 && strings.Contains(fd.added[i-1].text, "testing.Short()"))
			if guardedShort {
				continue
			}
			fp := report.Fingerprint("weakened-tests", rel, "skip", strconv.Itoa(skipOcc))
			skipOcc++
			out = append(out, &report.Finding{
				Kind: "weakened-tests", Rule: "weakened-tests",
				Path: rel, Line: nl.line, Col: 0,
				Message:  "Test weakened with skip call in diff",
				Severity: sev,
				ID:       fp,
				Extra:    map[string]any{"reason": "skip", "symbol": "skip", "introduced": true},
			})
		}
		if testAssertCallRe.MatchString(nl.text) {
			addedAssertions++
		}
	}
	removedAssertions := 0
	for _, line := range fd.removed {
		if testAssertCallRe.MatchString(line) {
			removedAssertions++
		}
	}
	if removedAssertions > addedAssertions {
		dropped := removedAssertions - addedAssertions
		line := 1
		if len(fd.added) > 0 {
			line = fd.added[0].line
		}
		out = append(out, &report.Finding{
			Kind: "weakened-tests", Rule: "weakened-tests",
			Path: rel, Line: line, Col: 0,
			Message:  fmt.Sprintf("Removed %d test assertion(s) without replacement", dropped),
			Severity: sev,
			ID:       report.Fingerprint("weakened-tests", rel, "dropped-assertions"),
			Extra:    map[string]any{"removed_assertions": removedAssertions, "added_assertions": addedAssertions, "symbol": "dropped-assertions", "introduced": true},
		})
	}
	return out
}

func checkTestOnlyBranches(cfg *config.Config, rel string, added []numberedLine) []*report.Finding {
	sev := cfg.RuleSeverity("test-only-branch", rel)
	if sev == config.Off {
		return nil
	}
	var out []*report.Finding
	occ := 0
	for _, nl := range added {
		if !testOnlyBranchRe.MatchString(nl.text) {
			continue
		}
		fp := report.Fingerprint("test-only-branch", rel, strconv.Itoa(occ))
		occ++
		out = append(out, &report.Finding{
			Kind: "test-only-branch", Rule: "test-only-branch",
			Path: rel, Line: nl.line, Col: 0,
			Message:  "Production code adds a test-only runtime branch",
			Severity: sev,
			ID:       fp,
			Extra:    map[string]any{"symbol": strings.TrimSpace(nl.text), "introduced": true},
		})
	}
	return out
}

func checkAddedDependencies(repo gitx.Repo, cfg *config.Config, mergeBase string) []*report.Finding {
	sev := cfg.RuleSeverity("added-dependency", "go.mod")
	if sev == config.Off {
		return nil
	}
	curData, err := os.ReadFile(filepath.Join(cfg.Root, "go.mod"))
	if err != nil {
		return nil
	}
	curMF, err := modfile.Parse("go.mod", curData, nil)
	if err != nil {
		return nil
	}
	baseReqs := map[string]bool{}
	if baseData, berr := repo.ShowFile(mergeBase, "go.mod"); berr == nil {
		if baseMF, perr := modfile.Parse("go.mod", baseData, nil); perr == nil {
			for _, req := range baseMF.Require {
				if !req.Indirect {
					baseReqs[req.Mod.Path] = true
				}
			}
		}
	}
	var out []*report.Finding
	for _, req := range curMF.Require {
		if req.Indirect || baseReqs[req.Mod.Path] {
			continue
		}
		line := 1
		if req.Syntax != nil {
			line = req.Syntax.Start.Line
		}
		out = append(out, &report.Finding{
			Kind: "added-dependency", Rule: "added-dependency",
			Path: "go.mod", Line: line, Col: 0,
			Message:  fmt.Sprintf("Added direct dependency %s %s", req.Mod.Path, req.Mod.Version),
			Severity: sev,
			ID:       report.Fingerprint("added-dependency", "go.mod", req.Mod.Path),
			Extra:    map[string]any{"package_name": req.Mod.Path, "version": req.Mod.Version, "symbol": req.Mod.Path, "introduced": true},
		})
	}
	return out
}
