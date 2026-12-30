package tools

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const twoForwards = `udp_forwards:
- {name: wg, listen_port: 51820, backend_host: 192.0.2.5, backend_port: 51820}
- {name: dns, listen_port: 53, backend_host: ns.example.com, backend_port: 53, backup_host: 192.0.2.9}
`

// udpHost is a machine with stand-ins for iptables and conntrack: the rules
// restored last, and what conntrack was asked to delete.
type udpHost struct {
	UDPForwardOptions
	dir   string
	names map[string]string
}

func newUDPHost(t *testing.T, config string) *udpHost {
	t.Helper()
	dir := t.TempDir()
	h := &udpHost{dir: dir, names: map[string]string{}}
	h.UDPForwardOptions = UDPForwardOptions{ConfigPath: filepath.Join(dir, "udp.yml"), BanSet: "ban", AuthSet: "auth",
		IptablesBin: filepath.Join(dir, "iptables-legacy"), IptablesRestore: filepath.Join(dir, "iptables-legacy-restore"),
		StatePath: filepath.Join(dir, "state.json"), FailoverPath: filepath.Join(dir, "failover.json"), SysctlRoot: dir,
		SetExists: func(string) bool { return false },
		ResolveIPv4: func(host string) (string, error) {
			if ip := h.names[host]; ip != "" {
				return ip, nil
			}
			return "", errors.New("cannot resolve backend host '" + host + "'")
		}}
	for name, value := range map[string]string{"ipv4/ip_forward": "1", "ipv4/conf/all/route_localnet": "0", "ipv4/conf/default/route_localnet": "0"} {
		path := filepath.Join(dir, "proc/sys/net", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		h.write(t, path, value+"\n", 0o644)
	}
	h.write(t, filepath.Join(dir, "iptables-legacy"), `#!/bin/sh
case "$*" in
*"-S HP_UDP_PRE") grep -s -- "-A HP_UDP_PRE" `+dir+`/rules | sed "s/-p udp/-p udp -m udp/" ;;
*HP_UDP_IN*|*DOCKER-USER*) exit 1 ;;
esac
exit 0
`, 0o755)
	h.write(t, filepath.Join(dir, "iptables-legacy-restore"), "#!/bin/sh\ncat > "+dir+"/rules\n", 0o755)
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	h.config(t, config)
	return h
}

func (h *udpHost) write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func (h *udpHost) config(t *testing.T, text string) { h.write(t, h.ConfigPath, text, 0o644) }

func (h *udpHost) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(raw)
}

func (h *udpHost) apply(t *testing.T) string {
	t.Helper()
	var out, errb bytes.Buffer
	if rc := h.Main(false, false, false, &out, &errb); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errb.String())
	}
	return out.String()
}

// One backend name that does not resolve at boot leaves out that forward
// only; a check for the panel's save still refuses the file.
func TestAnUnresolvedBackendLeavesTheOtherForwardsRunning(t *testing.T) {
	h := newUDPHost(t, twoForwards)
	said := h.apply(t)
	rules := h.read("rules")
	if !strings.Contains(rules, "--to-destination 192.0.2.5:51820") || strings.Contains(rules, "--dport 53 ") {
		t.Fatalf("rules:\n%s", rules)
	}
	if !strings.Contains(said, "forward dns is left out") || !strings.Contains(said, "applied 1 UDP forward(s)") {
		t.Fatalf("output: %s", said)
	}
	if state := h.read("state.json"); !strings.Contains(state, `"skipped":{"dns":"ns.example.com"}`) {
		t.Fatalf("state: %s", state)
	}
	var out, errb bytes.Buffer
	if h.Main(false, true, false, &out, &errb); !strings.Contains(errb.String(), "udp_forwards[1]: cannot resolve backend host") {
		t.Fatalf("--check: %s %s", out.String(), errb.String())
	}
	out.Reset()
	if rc := h.Main(false, false, true, &out, &errb); rc != 0 || !strings.Contains(out.String(), `"primary": null`) {
		t.Fatalf("--health-targets: %d %s", rc, out.String())
	}

	// It runs on its backup already: that one has an address.
	h.write(t, h.FailoverPath, `{"version": 1, "active": {"dns": "backup"}}`, 0o644)
	if h.apply(t); !strings.Contains(h.read("rules"), "--dport 53 -j DNAT --to-destination 192.0.2.9:53") {
		t.Fatalf("on the backup:\n%s", h.read("rules"))
	}
	if err := os.Remove(h.FailoverPath); err != nil {
		t.Fatal(err)
	}

	h.names["ns.example.com"] = "192.0.2.53"
	h.apply(t)
	delete(h.names, "ns.example.com")
	// A DNS outage later on: the rules made again keep the forward.
	h.apply(t)
	if !strings.Contains(h.read("rules"), "--dport 53 -j DNAT --to-destination 192.0.2.53:53") || strings.Contains(h.read("state.json"), "skipped") {
		t.Fatalf("after the name resolves:\n%s\n%s", h.read("rules"), h.read("state.json"))
	}
}

// Only the port whose backend changed loses its conntrack entries, and not
// those of traffic that passes through to someone else's port.
func TestAChangedForwardMovesItsClients(t *testing.T) {
	const config = `udp_forwards:
- {name: wg, listen_port: 51820, backend_host: 192.0.2.5, backend_port: 51820}
- {name: sip, listen_port: 5060, backend_host: 192.0.2.6, backend_port: 5060}
`
	h := newUDPHost(t, config)
	if said := h.apply(t); !strings.Contains(said, "conntrack is not installed") {
		t.Fatalf("without conntrack: %s", said)
	}
	h.write(t, filepath.Join(h.dir, "table"), `udp      17 118 src=198.51.100.7 dst=203.0.113.1 sport=40000 dport=51820 src=192.0.2.5 dst=192.0.2.1 sport=51820 dport=40000 [ASSURED] mark=0 use=1
udp      17 25 src=198.51.100.8 dst=203.0.113.1 sport=40001 dport=5060 src=192.0.2.6 dst=192.0.2.1 sport=5060 dport=40001 mark=0 use=1
udp      17 25 src=172.18.0.2 dst=198.51.100.9 sport=40002 dport=51820 src=198.51.100.9 dst=203.0.113.1 sport=51820 dport=40002 mark=0 use=1
`, 0o644)
	h.write(t, filepath.Join(h.dir, "conntrack"), `#!/bin/sh
case "$1" in -L) cat `+h.dir+`/table ;; *) echo "$*" >> `+h.dir+`/deleted ; exit 1 ;; esac
`, 0o755)
	h.apply(t)
	if got := h.read("deleted"); got != "" {
		t.Fatalf("nothing changed, yet: %s", got)
	}
	const deleted = "-D -p udp --orig-dst 203.0.113.1 --orig-port-dst 51820\n"
	h.config(t, strings.Replace(config, "192.0.2.5", "192.0.2.15", 1))
	if h.apply(t); h.read("deleted") != deleted {
		t.Fatalf("changed backend: %q", h.read("deleted"))
	}
	h.write(t, filepath.Join(h.dir, "table"), strings.ReplaceAll(h.read("table"), "192.0.2.5 ", "192.0.2.15 "), 0o644)
	h.config(t, `udp_forwards: [{name: sip, listen_port: 5060, backend_host: 192.0.2.6, backend_port: 5060}]`)
	if h.apply(t); h.read("deleted") != deleted+deleted {
		t.Fatalf("removed forward: %q", h.read("deleted"))
	}
}

// A port that had no forward: what clients sent to this machine meanwhile is
// on record without a backend, and would stay so while they keep sending.
func TestANewForwardTakesOverFlowsToThisMachine(t *testing.T) {
	listing := `udp 17 20 src=198.51.100.7 dst=203.0.113.1 sport=40000 dport=53 [UNREPLIED] src=203.0.113.1 dst=198.51.100.7 sport=53 dport=40000 mark=0 use=1
udp 17 20 src=203.0.113.1 dst=198.51.100.53 sport=40001 dport=53 src=198.51.100.53 dst=203.0.113.1 sport=53 dport=40001 mark=0 use=1`
	got := staleFlows(listing, changedPorts(nil, map[int]string{53: "192.0.2.53:53"}), map[string]bool{"203.0.113.1": true})
	if len(got) != 1 || got[0] != (udpFlow{"203.0.113.1", 53}) {
		t.Fatalf("%+v", got)
	}
}

// After an update there is no address file yet. The names do not resolve and
// the rules are made again: what runs goes on, to the address it has.
func TestADNSOutageAfterAnUpdateKeepsTheInstalledForwards(t *testing.T) {
	h := newUDPHost(t, twoForwards+`- {name: turn, listen_port: 3000-3001, backend_host: turn.example.com, backend_port: 4000-4001, backup_host: spare.example.com, backup_port: 5000-5001}
`)
	names := map[string]string{"ns.example.com": "192.0.2.53", "turn.example.com": "192.0.2.60", "spare.example.com": "192.0.2.61"}
	maps.Copy(h.names, names)
	h.write(t, h.FailoverPath, `{"version": 1, "active": {"turn": "backup"}}`, 0o644)
	h.apply(t)
	before := h.read("rules")
	if !strings.Contains(before, "--dport 3001 -j DNAT --to-destination 192.0.2.61:5001") {
		t.Fatalf("rules:\n%s", before)
	}
	if err := os.Remove(h.addressesPath()); err != nil {
		t.Fatal(err)
	}
	clear(h.names)
	for range 2 { // the second time with the file the first one wrote
		h.apply(t)
		if got := h.read("rules"); got != before {
			t.Fatalf("rules were\n%s\nand are\n%s", before, got)
		}
		// dns runs as it is configured; turn is on what may be its backup.
		if state := h.read("state.json"); !strings.Contains(state, `"skipped":{"turn":"turn.example.com"}`) || !strings.Contains(state, `"forwards":3`) {
			t.Fatalf("state: %s", state)
		}
	}
	if saved := h.read("udp-addresses.json"); !strings.Contains(saved, `"ns.example.com":"192.0.2.53"`) || strings.Contains(saved, "turn.example.com") {
		t.Fatalf("addresses: %s", saved)
	}
	maps.Copy(h.names, names)
	if h.apply(t); h.read("rules") != before || strings.Contains(h.read("state.json"), "skipped") {
		t.Fatalf("after DNS is back:\n%s\n%s", h.read("rules"), h.read("state.json"))
	}

	// Another backend that does not resolve: the forward stays where it is,
	// and is still reported, so that the panel's save fails.
	h.config(t, strings.Replace(twoForwards, "ns.example.com", "new.example.com", 1))
	said := h.apply(t)
	if !strings.Contains(h.read("rules"), "--dport 53 -j DNAT --to-destination 192.0.2.53:53") || !strings.Contains(h.read("state.json"), `"skipped":{"dns":"new.example.com"}`) {
		t.Fatalf("%s\n%s\n%s", said, h.read("rules"), h.read("state.json"))
	}
	if !strings.Contains(said, "its installed rule stays, to 192.0.2.53") || strings.Contains(said, "left out") {
		t.Fatalf("output: %s", said)
	}
}
