package jinja

import (
	"strings"
	"testing"
)

func TestTemplateRejectsOperationsAboveResourceLimits(t *testing.T) {
	env := NewEnvironment(nil)
	for _, source := range []string{`{{ '%65537s' % 'example' }}`, `{{ 1.0 | round(309) }}`} {
		tmpl, err := env.FromString("limits", source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.RenderTemplate(tmpl, nil); err == nil {
			t.Errorf("operation exceeded its resource limit: %s", source)
		}
	}
	if _, err := env.FromString("deep", "{{ "+strings.Repeat("not ", 65)+"false }}"); err == nil {
		t.Fatal("unary expression exceeded the parser depth limit")
	}
}

func TestExpandedValuesRespectResourceLimits(t *testing.T) {
	word := strings.Repeat("x", maxOutputBytes/2+1)
	if _, err := boundedReplace("aa", "a", word, -1, false); err == nil {
		t.Fatal("replacement exceeded the output budget")
	}
	if got, err := boundedReplace("aa", "a", "ñ", 1, false); err != nil || got != "ña" {
		t.Fatalf("a single Unicode replacement returned %v, %v", got, err)
	}
	if _, err := joinValues([]any{word, word}, "", false); err == nil {
		t.Fatal("joined values exceeded the output budget")
	}
	if got, err := joinWithAutoescape([]any{Markup("<strong>"), "<"}, "", true); err != nil || got != Markup("<strong>&lt;") {
		t.Fatalf("joined markup returned %v, %v", got, err)
	}
	if _, err := strFormat("{0}{0}", false, []any{word}, nil); err == nil {
		t.Fatal("formatted values exceeded the output budget")
	}
}

func TestComparisonDepthLimit(t *testing.T) {
	var a, b any = "a", "a"
	for range maxRenderDepth + 1 {
		a, b = []any{a}, []any{b}
	}
	if Equal(a, b) {
		t.Fatal("equality exceeded the comparison depth limit")
	}
	if _, err := compare(a, b); err == nil {
		t.Fatal("ordering exceeded the comparison depth limit")
	}
}
