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
