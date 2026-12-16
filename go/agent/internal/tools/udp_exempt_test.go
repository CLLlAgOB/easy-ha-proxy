package tools

import (
	"strings"
	"testing"
)

// A ban never closes UDP forwards to the allow lists: the ban rule leaves the
// exempt set out, but only when that set exists (a rule naming a missing set
// would fail the whole restore).
func TestUDPBanRuleLeavesTheAllowListsOut(t *testing.T) {
	forwards := []UDPForward{{Name: "wg", ListenStart: 51820, ListenEnd: 51820, BackendIP: "10.0.0.20",
		BackendStart: 51820, BanCheck: true}}
	o := UDPForwardOptions{BanSet: "haproxy_ban", AuthSet: "haproxy_ip_auth", ExemptSet: "haproxy_ban_exempt"}

	o.SetExists = func(string) bool { return true }
	rules := BuildUDPRuleCommandsExempt(forwards, o.BanSet, o.AuthSet, o.exemptSet())
	got := strings.Join(rules[0], " ")
	want := "-t raw -A HP_UDP_RAW -p udp --dport 51820 -m set --match-set haproxy_ban src -m set ! --match-set haproxy_ban_exempt src -m set ! --match-set haproxy_ip_auth src -j DROP"
	if got != want {
		t.Fatalf("ban rule\n got %s\nwant %s", got, want)
	}

	o.SetExists = func(string) bool { return false }
	rules = BuildUDPRuleCommandsExempt(forwards, o.BanSet, o.AuthSet, o.exemptSet())
	if got := strings.Join(rules[0], " "); strings.Contains(got, "haproxy_ban_exempt") {
		t.Fatalf("a missing exempt set must not be named: %s", got)
	}
}
