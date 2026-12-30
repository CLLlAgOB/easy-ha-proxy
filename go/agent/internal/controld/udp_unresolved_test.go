package controld

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/tools"
)

// The test binary stands in for the agent: "udp-forward" runs the generator,
// with the names in a file in place of DNS.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "udp-forward" {
		return
	}
	opts := tools.UDPForwardOptionsFromEnv()
	opts.ConfigPath = os.Args[3]
	opts.ResolveIPv4 = func(host string) (string, error) {
		raw, _ := os.ReadFile(os.Getenv("TEST_UDP_NAMES"))
		for _, line := range strings.Split(string(raw), "\n") {
			if name, ip, _ := strings.Cut(line, " "); name == host {
				return ip, nil
			}
		}
		return "", os.ErrNotExist
	}
	mode := strings.Join(os.Args[4:], " ")
	os.Exit(opts.Main(false, mode == "--check", mode == "--health-targets", os.Stdout, os.Stderr))
}

type udpStand struct {
	t                     *testing.T
	dir, names, state     string
	d                     *Daemon
	sink                  *udpAlertSink
	config, restarts, now string
}

const (
	stateAll     = `{"applied_at": "x", "forwards": 2, "local_backends": 0, "ports": 2, "version": 1}`
	stateSkipped = `{"applied_at": "x", "forwards": 1, "local_backends": 0, "ports": 1, "skipped": {"dns": "ns.example.com"}, "version": 1}`
)

// newUDPStand: "systemctl restart" of the unit installs everything once the
// name resolves, and leaves the forward out before.
func newUDPStand(t *testing.T) *udpStand {
	dir := t.TempDir()
	s := &udpStand{t: t, dir: dir, names: filepath.Join(dir, "names"), state: filepath.Join(dir, "state.json"),
		config: filepath.Join(dir, "udp.yml"), restarts: filepath.Join(dir, "restarts"), sink: &udpAlertSink{}}
	s.write(s.config, `udp_forwards:
- {name: wg, listen_port: 51820, backend_host: 192.0.2.5, backend_port: 51820, backup_host: 192.0.2.6}
- {name: dns, listen_port: 53, backend_host: ns.example.com, backend_port: 53, backup_host: 192.0.2.9}
`)
	s.write(filepath.Join(dir, "systemctl"), "#!/bin/sh\necho \"$@\" >> "+s.restarts+"\nif grep -qs ns.example.com "+s.names+"; then echo '"+
		stateAll+"' > "+s.state+"; else echo '"+stateSkipped+"' > "+s.state+"; fi\n")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("TEST_UDP_NAMES", s.names)
	s.d = NewDaemon(Options{UDPConfig: s.config, UDPForwardState: s.state, UDPFailoverState: filepath.Join(dir, "failover.json")})
	s.d.alerts = s.sink
	s.d.failover.probe = func(any, string, any) bool { return true }
	s.d.failover.resolve = func(_ context.Context, host string) bool { return strings.Contains(s.read(s.names), host) }
	return s
}

func (s *udpStand) write(path, text string) {
	s.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

func (s *udpStand) read(path string) string { raw, _ := os.ReadFile(path); return string(raw) }

func (s *udpStand) said() string {
	out := ""
	for _, o := range s.sink.obs {
		if o.Rule == udpUnresolvedRule {
			out += map[bool]string{true: "retired ", false: ""}[o.Retired] + map[bool]string{true: "on ", false: "off "}[*o.Active] + o.Subject + "\n"
		}
	}
	s.sink.obs = nil
	return out
}

// A forward left out at boot runs as soon as its name resolves, without the
// others being touched before, and with its backup watched from then on.
func TestAForwardLeftOutAtBootIsTriedAgain(t *testing.T) {
	s := newUDPStand(t)
	s.write(s.state, stateSkipped)
	f := s.d.failover
	for now := 1000.0; now < 1060; now += 5 {
		f.tick(now)
	}
	if s.read(s.restarts) != "" || s.said() != "on dns\non dns\n" {
		t.Fatalf("while the name does not resolve: restarts %q", s.read(s.restarts))
	}
	if f.state["wg"] == nil || f.state["dns"] != nil || f.errText != "" {
		t.Fatalf("the other forward's backup must be watched: %+v %q", f.state, f.errText)
	}
	s.write(s.names, "ns.example.com 192.0.2.53\n")
	for now := 1060.0; now < 1200; now += 5 {
		f.tick(now)
	}
	if got := s.read(s.restarts); got != "restart iptables-haproxy-udp.service\n" {
		t.Fatalf("restarts: %q", got)
	}
	if got := s.said(); got != "off dns\n" {
		t.Fatalf("reports: %q", got)
	}
	if f.state["dns"] == nil {
		t.Fatal("the forward's backup is not watched")
	}
}

// A backup server whose name did not resolve at first is used once it does.
func TestABackupNameIsLookedUpAgain(t *testing.T) {
	s := newUDPStand(t)
	s.write(s.config, "udp_forwards:\n- {name: wg, listen_port: 51820, backend_host: 192.0.2.5, backend_port: 51820, backup_host: spare.example.com}\n")
	s.write(s.state, stateAll)
	f := s.d.failover
	f.probe = func(ip any, _ string, _ any) bool { return ip == "192.0.2.6" }
	for now := 1000.0; now < 1060; now += 5 {
		f.tick(now)
	}
	if e := f.state["wg"]; e == nil || e.Active != "primary" || e.Backup != nil {
		t.Fatalf("before the name resolves: %+v", e)
	}
	s.write(s.names, "spare.example.com 192.0.2.6\n")
	for now := 1060.0; now < 1120; now += 5 {
		f.tick(now)
	}
	if e := f.state["wg"]; e.Active != "backup" || e.Backup != "192.0.2.6" {
		t.Fatalf("after the name resolves: %+v", e)
	}
}

// A forward that is no longer in the file is closed without a claim that it works.
func TestAnUnresolvedForwardThatIsGone(t *testing.T) {
	s := newUDPStand(t)
	s.write(s.state, stateSkipped)
	s.d.failover.tick(1000)
	s.said()
	s.write(s.state, stateAll)
	s.d.failover.tick(1030)
	if got := s.said(); got != "retired off dns\n" {
		t.Fatalf("reports: %q", got)
	}
}

// The panel's save refuses a name that does not resolve and touches nothing.
func TestSavingAnUnresolvedForwardIsRefused(t *testing.T) {
	s := newUDPStand(t)
	if _, err := s.d.applyUDPForwards(); err == nil || !strings.Contains(err.Error(), "udp_forwards[1]") {
		t.Fatalf("error: %v", err)
	}
	if s.read(s.restarts) != "" {
		t.Fatal("the rules were touched")
	}
	s.write(s.names, "ns.example.com 192.0.2.53\n")
	state, err := s.d.applyUDPForwards()
	if err != nil || state["skipped"] != nil {
		t.Fatalf("%v %v", state, err)
	}
}

// controld restarts on the backup while the main backend's name does not
// resolve: the forward stays on the backup when it is seen again.
func TestARestartRemembersTheBackupOfAnUnresolvedForward(t *testing.T) {
	s := newUDPStand(t)
	s.write(s.d.Opts.UDPFailoverState, `{"version": 1, "active": {"dns": "backup"}}`)
	s.write(s.state, stateAll)
	f := s.d.failover
	f.tick(1000)
	if !strings.Contains(s.read(s.d.Opts.UDPFailoverState), "dns") {
		t.Fatal("the generator would send it to the main backend")
	}
	s.write(s.names, "ns.example.com 192.0.2.53\n")
	f.tick(1030)
	if e := f.state["dns"]; e == nil || e.Active != "backup" {
		t.Fatalf("%+v", e)
	}
}
