package stages

import (
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func TestIssuesHereSkipsSitesWithoutALetsEncryptCertificate(t *testing.T) {
	site := func(kv ...any) *pyyaml.Map {
		m := pyyaml.NewMap()
		m.Set("domain", "a.example.org")
		for i := 0; i < len(kv); i += 2 {
			m.Set(kv[i].(string), kv[i+1])
		}
		return m
	}
	for _, tc := range []struct {
		name string
		site *pyyaml.Map
		want bool
	}{
		{"plain site", site(), true},
		{"tcp passthrough", site("tcp_passthrough", true), false},
		{"passthrough off", site("tcp_passthrough", false), true},
		{"paused", site("paused", true), false},
		{"renewal paused", site("cert_renewal_paused", true), false},
		{"external", site("certificate_source", "external"), false},
		{"internal CA", site("certificate_source", "internal"), false},
		{"letsencrypt wins over le_managed", site("certificate_source", "letsencrypt", "le_managed", false), true},
		{"le_managed false", site("le_managed", false), false},
		{"le_managed true", site("le_managed", true), true},
	} {
		if got := issuesHere(tc.site); got != tc.want {
			t.Errorf("%s: issuesHere = %v, want %v", tc.name, got, tc.want)
		}
	}
}
