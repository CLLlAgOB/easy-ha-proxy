package controld

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The exempt set mirrors what HAProxy reads from its allow lists: IPv4
// addresses and networks, comments and IPv6 left out, a /32 as an address.
func TestAllowListEntriesMirrorTheHAProxyLists(t *testing.T) {
	dir := t.TempDir()
	global := filepath.Join(dir, "whitelist.ip")
	admin := filepath.Join(dir, "admin.allow")
	if err := os.WriteFile(global, []byte("# HAProxy global whitelist\n192.0.2.10\n198.51.100.7/24 # office\n2001:db8::1\n\n203.0.113.5/32\nnot-an-address\n0.0.0.0/0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admin, []byte("192.0.2.10\n192.0.2.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := sortedKeys(allowListEntries(global, admin, filepath.Join(dir, "missing")))
	want := []string{"192.0.2.10", "192.0.2.20", "198.51.100.0/24", "203.0.113.5"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

// The admin list joins the exempt set only while haproxy.cfg says HAProxy
// lets it past a ban (admin IPs on).
func TestAdminListFollowsTheMarker(t *testing.T) {
	if !markerListsAdmin("global\n    # guardd-ban-exempt allow-list admin-list\n") {
		t.Fatal("admin IPs on: the admin list is exempt")
	}
	if markerListsAdmin("    # guardd-ban-exempt allow-list\n") {
		t.Fatal("admin IPs off: it is not")
	}
	if markerListsAdmin("    # guardd-ban-policy u02\n    acl admin-list\n") {
		t.Fatal("no marker (an older template): only the allow list")
	}
}

// A ban placed by hand keeps a signed-in address out of the auth set; an
// automatic ban does not. Without a ban table read the set is left alone.
func TestManualBanOutweighsASignIn(t *testing.T) {
	signedIn := map[string]flaggedRow{
		"192.0.2.1": {left: 300},
		"192.0.2.2": {left: 300},
		"192.0.2.3": {left: 300},
	}
	banned := map[string]flaggedRow{
		"192.0.2.1": {code: manualBanCode},
		"192.0.2.2": {code: 40},
		"192.0.2.9": {code: manualBanCode},
	}
	got := sortedKeys(signedInOutsideManualBans(signedIn, banned))
	if want := []string{"192.0.2.2", "192.0.2.3"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if signedInOutsideManualBans(signedIn, nil) != nil {
		t.Fatal("an unread ban table leaves the set alone")
	}
	if n := len(signedInOutsideManualBans(signedIn, map[string]flaggedRow{})); n != 3 {
		t.Fatalf("no bans: %d signed in kept, want 3", n)
	}
}
