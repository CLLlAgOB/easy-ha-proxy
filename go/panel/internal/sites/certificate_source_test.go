package sites

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"testing"
)

// A site is issued by its own certificate_source; one created without it
// would get Let's Encrypt even where the installation uses its internal CA.
func TestNewSiteStartsWithTheDefaultCertificateSource(t *testing.T) {
	internal := pycompat.NewMap("site_defaults", pycompat.NewMap("certificate_source", "internal", "le_managed", false))
	cases := []struct {
		name       string
		site       *pycompat.Map
		config     *pycompat.Map
		wantSource any
		wantLE     any
	}{
		{"internal install", pycompat.NewMap("name", "a.example.test"), internal, "internal", false},
		{"letsencrypt install", pycompat.NewMap("name", "a.example.test"),
			pycompat.NewMap("site_defaults", pycompat.NewMap("certificate_source", "letsencrypt")), "letsencrypt", true},
		{"explicit source kept", pycompat.NewMap("name", "a.example.test", "certificate_source", "external"), internal, "external", nil},
		{"no defaults", pycompat.NewMap("name", "a.example.test"), pycompat.NewMap(), nil, nil},
		{"invalid default", pycompat.NewMap("name", "a.example.test"),
			pycompat.NewMap("site_defaults", pycompat.NewMap("certificate_source", "acme")), nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			startWithDefaultCertificateSource(tc.site, tc.config)
			if got := tc.site.Value("certificate_source"); got != tc.wantSource {
				t.Fatalf("certificate_source = %v, want %v", got, tc.wantSource)
			}
			if got := tc.site.Value("le_managed"); got != tc.wantLE {
				t.Fatalf("le_managed = %v, want %v", got, tc.wantLE)
			}
		})
	}
}
