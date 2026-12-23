package jinja

import "testing"

func TestSystemdEscape(t *testing.T) {
	env := NewEnvironment(nil)
	env.Autoescape = false
	AddAnsibleFilters(env)
	cases := []struct{ in, want string }{
		{"authelia", "authelia"},
		{"/opt/authelia/configuration.yml", "/opt/authelia/configuration.yml"},
		{`x" LD_PRELOAD="/tmp/evil.so`, `x\" LD_PRELOAD=\"/tmp/evil.so`},
		{`back\slash`, `back\\slash`},
		{"100%hostile", "100%%hostile"},
		{"line\nbreak", `line\nbreak`},
		{"tab\there", `tab\there`},
		{"bell\x07del\x7f", `bell\x07del\x7f`},
		{"", ""},
	}
	for _, c := range cases {
		tmpl, err := env.FromString("t", `{{ v | systemd_escape }}`)
		if err != nil {
			t.Fatal(err)
		}
		out, err := env.RenderTemplate(tmpl, map[string]any{"v": c.in})
		if err != nil {
			t.Fatal(err)
		}
		if out != c.want {
			t.Errorf("systemd_escape(%q) = %q, want %q", c.in, out, c.want)
		}
	}
}
