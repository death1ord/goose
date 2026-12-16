package health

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

func TestHealthRespectsLibraryModulesAndPublicPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/publicsdk\n\ngo 1.24\n",
		"client.go": `package publicsdk

type Config struct {
	Endpoint string
}

func NewClient(cfg Config) *Client {
	return &Client{cfg: cfg}
}

type Client struct {
	cfg Config
}

func (c *Client) Endpoint() string {
	return c.cfg.Endpoint
}
`,
		"models.go": `package publicsdk

// Pure DTO/types file with no executable functions or methods.
type UserDTO struct {
	ID   string
	Name string
}
`,
		"client_test.go": `package publicsdk

import "testing"

func TestClient(t *testing.T) {
	c := NewClient(Config{Endpoint: "https://api.example.com"})
	if c.Endpoint() == "" {
		t.Fatal("empty endpoint")
	}
}
`,
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Defaults()
	cfg.Root = dir
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)

	res := Run(Input{
		Facts:      proj,
		Graph:      g,
		Cfg:        cfg,
		ModulePath: proj.Module.Path,
		Opts: Options{
			Complexity:   true,
			FileScores:   true,
			Targets:      true,
			Score:        true,
			CoverageGaps: true,
		},
	})

	if res.Vital.DeadFilePercent != 0 {
		t.Errorf("polyrepo library DeadFilePercent = %v, want 0", res.Vital.DeadFilePercent)
	}
	if res.Vital.DeadExportPercent != 0 {
		t.Errorf("polyrepo library DeadExportPercent = %v, want 0", res.Vital.DeadExportPercent)
	}
	if res.Score.Penalties["dead_files"] != 0 || res.Score.Penalties["dead_exports"] != 0 {
		t.Errorf("polyrepo library must not receive dead_files/dead_exports penalties: %+v", res.Score.Penalties)
	}
	for _, fs := range res.FileScores {
		if fs.DeadCodeRatio != 0 {
			t.Errorf("file %s DeadCodeRatio = %v, want 0", fs.Path, fs.DeadCodeRatio)
		}
	}
	for _, tgt := range res.Targets {
		if tgt.Category == "remove_dead_code" {
			t.Errorf("unexpected remove_dead_code target on public library file: %+v", tgt)
		}
	}
	if res.Gaps != nil {
		for _, uf := range res.Gaps.Files {
			if uf.Path == "models.go" {
				t.Errorf("pure type/DTO file models.go must not be flagged as untested file: %+v", res.Gaps)
			}
		}
	}
}

func TestHealthRespectsConsumers(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	parent := t.TempDir()
	svcDir := filepath.Join(parent, "svc")
	files := map[string]string{
		"svc/go.mod":  "module example.com/svc\n\ngo 1.24\n",
		"svc/main.go": "package main\n\nfunc main() {}\n",
		"svc/store/store.go": `package store

func Open() int { return 1 }

func Legacy() int { return 2 }
`,
		"other/go.mod":  "module example.com/other\n\ngo 1.24\n",
		"other/main.go": "package main\n\nimport \"example.com/svc/store\"\n\nfunc main() { _ = store.Open() }\n",
	}
	for rel, body := range files {
		full := filepath.Join(parent, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Root = svcDir
	cfg.Polyrepo = true
	cfg.Consumers = []string{"../*"}
	ld, err := loader.Load(context.Background(), loader.Options{Dir: svcDir, Tests: true})
	if err != nil {
		t.Fatal(err)
	}
	proj := facts.Build(ld)
	g := graph.Build(proj)
	res := Run(Input{
		Facts:      proj,
		Graph:      g,
		Cfg:        cfg,
		ModulePath: proj.Module.Path,
		Opts: Options{
			Complexity: true,
			FileScores: true,
			Targets:    true,
			Score:      true,
		},
	})
	if res.Vital.DeadFilePercent != 0 {
		t.Errorf("consumer-imported store/store.go must not be dead file; DeadFilePercent=%v", res.Vital.DeadFilePercent)
	}
	// Only Legacy (1 of 2 exports) should be dead, not Open (which would be 100%).
	if res.Vital.DeadExportPercent != 50 {
		t.Errorf("expected DeadExportPercent=50 (Legacy dead, Open alive via consumer), got %v", res.Vital.DeadExportPercent)
	}
}
