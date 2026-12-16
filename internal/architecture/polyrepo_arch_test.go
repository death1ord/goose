package architecture

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/graph"
)

func TestBannedCallPolyrepoLocalVarAndV2Imports(t *testing.T) {
	dir := t.TempDir()
	packPath := filepath.Join(dir, "policy.json")
	packBody := `{
  "version": 1,
  "name": "polyrepo",
  "rules": [
    {
      "id": "no-stdlib-log-fatal",
      "kind": "banned-call",
      "callees": ["log.Fatal"],
      "severity": "error",
      "message": "do not call stdlib log.Fatal"
    },
    {
      "id": "no-sdk-legacy",
      "kind": "banned-call",
      "callees": ["sdk.LegacyCall"],
      "severity": "error",
      "message": "do not call sdk.LegacyCall"
    }
  ]
}`
	if err := os.WriteFile(packPath, []byte(packBody), 0o644); err != nil {
		t.Fatal(err)
	}

	okZapVar := "package p\nimport \"go.uber.org/zap\"\nfunc OK(log *zap.Logger) { log.Fatal(\"boom\") }\n"
	okAliasShadow := "package p\nimport log \"go.uber.org/zap\"\nfunc OK2() { log.Fatal(\"boom\") }\n"
	badV2 := "package p\nimport \"github.com/org/sdk/v2\"\nfunc Bad() { sdk.LegacyCall() }\n"

	proj := &facts.Project{
		Files: map[string]*facts.FileFacts{
			filepath.Join(dir, "ok_var.go"): {
				Path: filepath.Join(dir, "ok_var.go"), Rel: "ok_var.go", PkgPath: "example/p",
				Imports: []facts.ImportInfo{{Path: "go.uber.org/zap", Line: 2}},
				Src:     okZapVar,
			},
			filepath.Join(dir, "ok_alias.go"): {
				Path: filepath.Join(dir, "ok_alias.go"), Rel: "ok_alias.go", PkgPath: "example/p",
				Imports: []facts.ImportInfo{{Path: "go.uber.org/zap", Name: "log", Line: 2}},
				Src:     okAliasShadow,
			},
			filepath.Join(dir, "bad_v2.go"): {
				Path: filepath.Join(dir, "bad_v2.go"), Rel: "bad_v2.go", PkgPath: "example/p",
				Imports: []facts.ImportInfo{{Path: "github.com/org/sdk/v2", Line: 2}},
				Src:     badV2,
			},
		},
	}
	cfg := config.Defaults()
	cfg.Root = dir
	cfg.RulePacks = []string{"policy.json"}

	a := &Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg}
	res, err := a.Run(Options{Policy: true, SelectorsSet: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Path != "bad_v2.go" {
		t.Fatalf("expected exactly 1 policy-violation on bad_v2.go (no FP on zap log.Fatal), got %+v", res.Findings)
	}
}

func TestDeepImportIgnoresExternalNestedSubmodule(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules["deep-import"] = string(config.Warn)

	proj := &facts.Project{
		Module: facts.ModuleInfo{
			Path:     "github.com/org/platform",
			Requires: []string{"github.com/org/platform/sdk"},
		},
		Files: map[string]*facts.FileFacts{
			"/repo/main.go": {
				Path:    "/repo/main.go",
				Rel:     "main.go",
				PkgPath: "github.com/org/platform",
				Imports: []facts.ImportInfo{
					{Path: "github.com/org/platform/sdk/v2/client", Line: 3},
					{Path: "github.com/org/platform/feature/sub/deep", Line: 4},
				},
			},
		},
	}
	a := &Analysis{Proj: proj, Cfg: cfg}
	res, err := a.Run(Options{Boundaries: true, SelectorsSet: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		if f.Kind == "deep-import" {
			spec, _ := f.Extra["specifier"].(string)
			got[spec] = true
		}
	}
	if got["github.com/org/platform/sdk/v2/client"] {
		t.Errorf("external nested submodule must not be flagged as deep-import")
	}
	if !got["github.com/org/platform/feature/sub/deep"] {
		t.Errorf("expected internal deep import to still be flagged")
	}
}
