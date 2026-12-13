package architecture

import (
	"os"
	"path/filepath"
	"testing"

	"goose/internal/config"
	"goose/internal/facts"
	"goose/internal/graph"
)

func TestBannedImportAllowNames(t *testing.T) {
	dir := t.TempDir()
	packPath := filepath.Join(dir, "team.json")
	packBody := `{
  "version": 1,
  "name": "team",
  "rules": [
    {
      "id": "strings-prefix-only",
      "kind": "banned-import",
      "specifiers": ["strings"],
      "allowNames": ["HasPrefix"],
      "severity": "error",
      "message": "only strings.HasPrefix allowed"
    }
  ]
}`
	if err := os.WriteFile(packPath, []byte(packBody), 0o644); err != nil {
		t.Fatal(err)
	}

	okSrc := "package p\nimport \"strings\"\nfunc F(s string) bool { return strings.HasPrefix(s, \"a\") }\n"
	badSrc := "package p\nimport \"strings\"\nfunc G(s string) bool { return strings.Contains(s, \"a\") }\n"

	proj := &facts.Project{
		Files: map[string]*facts.FileFacts{
			filepath.Join(dir, "ok.go"): {
				Path: filepath.Join(dir, "ok.go"), Rel: "ok.go", PkgPath: "example/p",
				Imports: []facts.ImportInfo{{Path: "strings", Line: 2}},
				Src:     okSrc,
			},
			filepath.Join(dir, "bad.go"): {
				Path: filepath.Join(dir, "bad.go"), Rel: "bad.go", PkgPath: "example/p",
				Imports: []facts.ImportInfo{{Path: "strings", Line: 2}},
				Src:     badSrc,
			},
		},
	}
	cfg := config.Defaults()
	cfg.Root = dir
	cfg.RulePacks = []string{"team.json"}

	a := &Analysis{Proj: proj, Graph: graph.Build(proj), Cfg: cfg}
	res, err := a.Run(Options{Policy: true, SelectorsSet: true})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected exactly 1 policy-violation (bad.go only), got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Path != "bad.go" {
		t.Errorf("expected violation on bad.go, got %s", f.Path)
	}
	if msg, _ := f.Extra["message"].(string); msg == "" {
		t.Errorf("expected policy-violation Extra[message] to be populated, got %+v", f.Extra)
	}
}
