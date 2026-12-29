package sites

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"easy-ha-proxy/panel/shared/pycompat"
)

func source(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Skipf("the sources are not here: %v", err)
	}
	return string(raw)
}

func found(text, pattern string) map[string]bool {
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
		out[m[1]] = true
	}
	return out
}

// A key the editor sends but this list lacks could never be cleared; a key
// this list has but the editor does not send would be lost with every save.
func TestTheEditorsKeysAreTheOnesItSends(t *testing.T) {
	script := source(t, "go/panel/web/static/js/haproxy_site_edit.js")
	sent := found(script, `\bsite\.([a-z_]+)\s*=[^=]`)
	for key := range found(script, `"([a-z_]+)"`) {
		if editorKeys[key] {
			sent[key] = true // the lists of keys written with site[key]
		}
	}
	delete(sent, "geo_disable") // replaced by geo
	for key := range sent {
		if !editorKeys[key] {
			t.Errorf("%s is sent by the editor and missing from editorKeys", key)
		}
	}
	notSent := map[string]bool{"servers_preset_id": true, "geo_mode": true}
	for key := range editorKeys {
		if !sent[key] && !notSent[key] {
			t.Errorf("%s is in editorKeys, but the editor never sends it", key)
		}
	}
}

func TestSettingsTheEditorDoesNotShowSurviveASave(t *testing.T) {
	template := source(t, "ansible/roles/haproxy/templates/haproxy.cfg.j2")
	stored, sent := pycompat.NewMap(), pycompat.NewMap("name", "shop", "max_req_rate", int64(50))
	unshown := 0
	for key := range found(template, `\b(?:s|site)\.([a-z_]+)\b`) {
		stored.Set(key, "stored")
		if !editorKeys[key] {
			unshown++
		}
	}
	stored.Set("note_by_hand", "stored")
	if unshown < 9 {
		t.Fatalf("only %d such settings found in the template; did its spelling change?", unshown)
	}
	saved := KeepUnshownSettings(sent, stored)
	stored.Each(func(k, _ any) {
		key := k.(string)
		switch _, has := saved.Get(key); {
		case editorKeys[key] && key != "name" && key != "max_req_rate" && has:
			t.Errorf("%s was cleared in the editor and came back", key)
		case !editorKeys[key] && !has:
			t.Errorf("%s was lost", key)
		}
	})
	if saved.Value("max_req_rate") != int64(50) || saved.Value("name") != "shop" {
		t.Error("what the editor sent was replaced")
	}
	if _, has := sent.Get("note_by_hand"); has {
		t.Error("the request itself was changed")
	}
}

func TestTheOldGeoSwitchFollowsTheEditor(t *testing.T) {
	stored := pycompat.NewMap("geo_disable", true)
	for _, tc := range []struct {
		name string
		sent *pycompat.Map
		want any
	}{
		{"a page that does not know it", pycompat.NewMap(), true},
		{"set to default", pycompat.NewMap("geo_disable", false), nil},
		{"switched on", pycompat.NewMap("geo", true), nil},
		{"left off", pycompat.NewMap("geo", false, "geo_disable", false), nil},
	} {
		if got := KeepUnshownSettings(tc.sent, stored).Value("geo_disable"); got != tc.want {
			t.Errorf("%s: geo_disable = %v, want %v", tc.name, got, tc.want)
		}
	}
}
