package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/deadcode"
)

func TestPolyrepoCacheRoundTripParity(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test needs the go command")
	}
	dir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "cache")
	files := map[string]string{
		"go.mod": `module example.com/cachedlib

go 1.24

tool example.com/mytool/cmd/gen

require (
	example.com/mytool v0.0.0
	example.com/ext v0.0.0
)

replace (
	example.com/mytool => ./mytool
	example.com/ext => ./ext
)
`,
		"mytool/go.mod":          "module example.com/mytool\n\ngo 1.24\n",
		"mytool/cmd/gen/main.go": "package main\nfunc main() {}\n",
		"ext/go.mod":             "module example.com/ext\n\ngo 1.24\n",
		"ext/ext.go":             "package ext\nfunc Register(cb func(a int, b string)) { cb(1, \"x\") }\n",
		"sdk.go": `package cachedlib

import (
	"io"

	"example.com/ext"
	"example.com/cachedlib/internal/dto"
)

type base struct{}

func (base) Ping() error { return nil }

type Client struct {
	base
}

type Stream interface {
	Read(p []byte) (int, error)
}

func Fetch() *dto.Item {
	ext.Register(onEvent)
	var s Stream
	_, _ = io.Copy(io.Discard, s)
	return &dto.Item{ID: "1"}
}

func onEvent(a int, unusedCallbackParam string) { _ = a }
`,
		"internal/dto/item.go": `package dto

type Item struct {
	ID    string
	Label string
}

func (i *Item) Display() string { return i.ID }
`,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Defaults()
	cfg.Root = dir
	cfg.Cache.Dir = cacheDir
	cfg.Rules["unused-parameters"] = string(config.Warn)
	cfg.Rules["unused-interface-methods"] = string(config.Warn)

	// Cold run (populates cache).
	ec1, err := LoadAndBuild(context.Background(), cfg, true)
	if err != nil {
		t.Fatalf("cold LoadAndBuild failed: %v", err)
	}
	doc1 := ec1.DeadCode(deadcode.Options{})

	// Warm run (loads from gob cache).
	ec2, err := LoadAndBuild(context.Background(), cfg, true)
	if err != nil {
		t.Fatalf("warm LoadAndBuild failed: %v", err)
	}
	doc2 := ec2.DeadCode(deadcode.Options{})

	if len(doc1.Findings) != 0 || len(doc2.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean polyrepo library; cold=%+v warm=%+v", doc1.Findings, doc2.Findings)
	}
	if !reflect.DeepEqual(ec1.Proj.Module.Tools, ec2.Proj.Module.Tools) || len(ec2.Proj.Module.Tools) != 1 {
		t.Errorf("Tools not preserved across cache: cold=%v warm=%v", ec1.Proj.Module.Tools, ec2.Proj.Module.Tools)
	}
	if !reflect.DeepEqual(ec1.Proj.UsedAsFuncVal, ec2.Proj.UsedAsFuncVal) || len(ec2.Proj.UsedAsFuncVal) == 0 {
		t.Errorf("UsedAsFuncVal not preserved across cache: cold=%v warm=%v", ec1.Proj.UsedAsFuncVal, ec2.Proj.UsedAsFuncVal)
	}
	if !reflect.DeepEqual(ec1.Proj.ExternalIfaceMethods, ec2.Proj.ExternalIfaceMethods) || len(ec2.Proj.ExternalIfaceMethods) == 0 {
		t.Errorf("ExternalIfaceMethods not preserved across cache: cold=%v warm=%v", ec1.Proj.ExternalIfaceMethods, ec2.Proj.ExternalIfaceMethods)
	}
	if len(ec2.Proj.EmbeddedTypes) == 0 || len(ec2.Proj.SignatureTypes) == 0 {
		t.Errorf("EmbeddedTypes/SignatureTypes not preserved across cache: emb=%v sig=%v", ec2.Proj.EmbeddedTypes, ec2.Proj.SignatureTypes)
	}
}
