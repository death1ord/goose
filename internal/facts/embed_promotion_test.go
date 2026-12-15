package facts_test

import (
	"context"
	"testing"

	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/loader"
)

// A promoted field whose own type is a small struct used to panic: the
// embedding path in Selection.Index() was walked against the selected
// field's type instead of the receiver's.
func TestBuildCreditsEmbeddedFieldsOnPromotedSelection(t *testing.T) {
	files := map[string]string{
		"go.mod": "module testmod\n\ngo 1.24\n",
		"model.go": `package testmod

type Leaf struct{ V int }

type Base struct{ L Leaf }

type Outer struct {
	A, B, C int
	Base
}

type Mid struct{ Base }

type Top struct {
	X int
	Mid
}

func UseOuter(o Outer) int { return o.L.V }

func UseTop(t *Top) int { return t.L.V }
`,
	}
	dir := writeTestModule(t, files)
	ld, err := loader.Load(context.Background(), loader.Options{Dir: dir})
	if err != nil {
		t.Fatalf("loader.Load failed: %v", err)
	}
	proj := facts.Build(ld)

	for _, k := range [][2]string{{"Outer", "Base"}, {"Top", "Mid"}, {"Mid", "Base"}} {
		key := facts.MakeKey(facts.KindField, "testmod", k[0], k[1])
		if len(proj.Uses[key]) == 0 {
			t.Errorf("expected embed use for %s.%s, got 0", k[0], k[1])
		}
	}
}
