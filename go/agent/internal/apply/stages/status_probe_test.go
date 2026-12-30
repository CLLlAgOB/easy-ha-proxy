package stages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	"gopkg.in/yaml.v3"
)

func TestAuthRequestChecksumMatchesTheBundledLua(t *testing.T) {
	root := repoRoot(t)
	defaults, err := os.ReadFile(filepath.Join(root, "ansible", "roles", "healthcheck", "defaults", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Artifacts []struct {
			Name     string
			Checksum string `yaml:"expected_checksum"`
		} `yaml:"status_check_managed_artifacts"`
	}
	if err := yaml.Unmarshal(defaults, &manifest); err != nil {
		t.Fatal(err)
	}
	lua, err := os.ReadFile(filepath.Join(root, "ansible", "roles", "authelia", "files", "lua", "auth-request.lua"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.ReplaceAll(string(lua), "\r\n", "\n")))
	for _, artifact := range manifest.Artifacts {
		if artifact.Name == "haproxy-auth-request-lua" && artifact.Checksum == hex.EncodeToString(sum[:]) {
			return
		}
	}
	t.Fatalf("the health check must pin the bundled auth-request.lua checksum %x", sum)
}

// The status check's one-pass probe, against stand-ins for systemctl,
// dpkg-query, apt-cache, docker and snap.
func TestTheStatusProbeAnswersInTheShapeTheSummariesRead(t *testing.T) {
	version := filepath.Join(t.TempDir(), "version")
	os.WriteFile(version, []byte("v1\n"), 0o644)
	asked := map[string]int{}
	var calls []string
	sys := &engine.System{Exec: func(name string, args ...string) (string, int, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch name {
		case "systemctl":
			unit := args[1]
			asked[unit]++
			switch unit {
			case "ok":
				return "active\n", 0, nil
			case "flaky": // turns active on its second probe, as a unit restarted moments before
				if asked[unit] > 1 {
					return "active\n", 0, nil
				}
				return "activating\n", 3, nil
			case "reloading": // exit code 0 while HAProxy reloads
				if asked[unit] > 1 {
					return "active\n", 0, nil
				}
				return "reloading\n", 0, nil
			}
			return "inactive\n", 3, nil
		case "dpkg-query":
			if args[len(args)-1] == "haproxy" {
				return "3.2.1-1", 0, nil
			}
			return "", 1, nil
		case "apt-cache":
			return "haproxy:\n  Installed: 3.2.1-1\n  Candidate: 3.2.2-1\nipset:\n  Installed: (none)\n  Candidate: 7.15-1\n", 0, nil
		case "docker":
			return `[{"Name": "/authelia", "State": {"Status": "running", "Health": {"Status": "healthy"}}}]`, 1, nil
		case "snap":
			if args[1] == "certbot" {
				return "Name Version\ncertbot 5.1.0\n", 0, nil
			}
			return "", 1, nil
		}
		t.Fatalf("unexpected %s %v", name, args)
		return "", 0, nil
	}}
	spec, _ := json.Marshal(map[string]any{
		"units":   []any{map[string]any{"name": "ok", "label": "OK"}, map[string]any{"name": "flaky"}, map[string]any{"name": "gone"}, map[string]any{"name": "reloading"}},
		"retries": 2, "delay": 0,
		"daemon_files": []any{map[string]any{"name": "ok", "version_file": version}},
		"artifacts":    []any{map[string]any{"name": "missing", "path": "/nonexistent/file"}},
		"apt":          []any{"haproxy", "ipset"},
		"docker":       []any{map[string]any{"name": "authelia"}, map[string]any{"name": "redis"}},
		"snaps":        []any{"certbot", "lego"},
	})
	probe := &statusProbe{spec: string(spec)}
	if _, err := probe.Check(sys); err != nil {
		t.Fatal(err)
	}
	var report map[string]map[string][]map[string]any
	if err := json.Unmarshal([]byte(probe.Output), &report); err != nil {
		t.Fatal(err)
	}

	units := map[string]string{}
	for _, r := range report["systemd"]["results"] {
		item := r["item"].(map[string]any)
		units[item["name"].(string)] = strings.TrimSpace(r["stdout"].(string))
		if item["name"] == "ok" && item["label"] != "OK" {
			t.Errorf("the item lost its fields: %v", item)
		}
	}
	if units["ok"] != "active" || units["flaky"] != "active" || units["reloading"] != "active" || units["gone"] != "inactive" {
		t.Errorf("units %v", units)
	}
	// Only units not yet active are asked again, at most `retries` times.
	if asked["ok"] != 1 || asked["flaky"] != 2 || asked["reloading"] != 2 || asked["gone"] != 3 {
		t.Errorf("asked %v", asked)
	}

	sum := sha256.Sum256([]byte("v1\n"))
	if got := report["daemon_versions"]["results"][0]["stat"].(map[string]any)["checksum"]; got != hex.EncodeToString(sum[:]) {
		t.Errorf("checksum %v", got)
	}
	if got := report["artifacts"]["results"][0]["stat"].(map[string]any); got["exists"] != false {
		t.Errorf("missing artifact %v", got)
	}

	installed := report["apt_installed"]["results"]
	if installed[0]["item"] != "haproxy" || installed[0]["rc"] != 0.0 || installed[0]["stdout"] != "3.2.1-1" || installed[1]["rc"] != 1.0 {
		t.Errorf("installed %v", installed)
	}
	policy := map[string]string{}
	for _, r := range report["apt_candidate"]["results"] {
		policy[r["item"].(string)] = r["stdout"].(string)
	}
	if !strings.Contains(policy["haproxy"], "Candidate: 3.2.2-1") || strings.Contains(policy["haproxy"], "7.15-1") ||
		!strings.Contains(policy["ipset"], "Candidate: 7.15-1") {
		t.Errorf("policy %v", policy)
	}
	if strings.Count(strings.Join(calls, "\n"), "apt-cache policy") != 1 {
		t.Error("apt-cache asked more than once")
	}

	containers := map[string]map[string]any{}
	for _, r := range report["docker"]["results"] {
		containers[r["item"].(map[string]any)["name"].(string)] = r
	}
	health := containers["authelia"]["container"].(map[string]any)["State"].(map[string]any)["Health"].(map[string]any)["Status"]
	if containers["authelia"]["exists"] != true || health != "healthy" || containers["redis"]["exists"] != false {
		t.Errorf("containers %v", containers)
	}

	snaps := map[string]map[string]any{}
	for _, r := range report["snaps"]["results"] {
		snaps[r["item"].(string)] = r
	}
	lines := snaps["certbot"]["stdout_lines"].([]any)
	if snaps["certbot"]["rc"] != 0.0 || lines[len(lines)-1] != "certbot 5.1.0" || snaps["lego"]["rc"] == 0.0 {
		t.Errorf("snaps %v", snaps)
	}
}

// Health with no verdict yet (starting, or "unhealthy" left by docker pause
// with no failed probe) is asked again until it settles or one probe interval
// has passed; a container that fails its checks is reported at once.
func TestTheStatusProbeWaitsForHealthThatHasNotSettled(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	slept := time.Duration(0)
	origNow, origSleep := containerSettleNow, containerSettleSleep
	t.Cleanup(func() { containerSettleNow, containerSettleSleep = origNow, origSleep })
	containerSettleNow = func() time.Time { return now }
	containerSettleSleep = func(d time.Duration) { now = now.Add(d); slept += d }

	inspections := map[string]int{}
	container := func(name, health string, streak int) string {
		return fmt.Sprintf(`{"Name": "/%s", "State": {"Status": "running", "Health": {"Status": %q, "FailingStreak": %d}},`+
			` "Config": {"Healthcheck": {"Interval": 10000000000, "Timeout": 2000000000}}}`, name, health, streak)
	}
	sys := &engine.System{Exec: func(name string, args ...string) (string, int, error) {
		if name != "docker" {
			t.Fatalf("unexpected %s %v", name, args)
		}
		var out []string
		for _, c := range args[3:] {
			inspections[c]++
			switch c {
			case "paused": // healthy again at its next probe
				if inspections[c] > 2 {
					out = append(out, container(c, "healthy", 0))
				} else {
					out = append(out, container(c, "unhealthy", 0))
				}
			case "sick":
				out = append(out, container(c, "unhealthy", 4))
			case "stuck":
				out = append(out, container(c, "starting", 0))
			}
		}
		return "[" + strings.Join(out, ",") + "]", 0, nil
	}}
	items := []map[string]any{{"name": "paused"}, {"name": "sick"}, {"name": "stuck"}}
	health := map[string]string{}
	for _, r := range probeContainers(sys, items)["results"].([]any) {
		m := r.(map[string]any)
		c := m["container"].(map[string]any)
		health[fmt.Sprint(m["item"].(map[string]any)["name"])] = fmt.Sprint(dig(c, "State", "Health", "Status"))
	}
	if health["paused"] != "healthy" || health["sick"] != "unhealthy" || health["stuck"] != "starting" {
		t.Fatalf("health %v", health)
	}
	if inspections["sick"] != 1 {
		t.Fatalf("a container with failed probes was asked %d times", inspections["sick"])
	}
	// interval 10 s + timeout 2 s + slack 5 s, in 2 s steps.
	if slept < 17*time.Second || slept > 19*time.Second {
		t.Fatalf("waited %v for the stuck container", slept)
	}
}

// Without the country filter an installation goes on when DB-IP cannot be
// reached; the check at its end must not call that run failed.
func TestAFailedGeoIPUpdateFailsTheCheckOnlyWithTheFilterOn(t *testing.T) {
	const geoip = "easy-ha-proxy-geoip-update.service"
	for _, tc := range []struct {
		name, selection, broken string
		fails                   bool
	}{
		{"filter off", `{"access_filter_enabled": false}`, geoip, false},
		{"filter on", `{"access_filter_enabled": true}`, geoip, true},
		{"selection unknown", "", geoip, true},
		{"another job", `{"access_filter_enabled": false}`, "journal-vacuum.service", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := &engine.System{Root: t.TempDir(), Exec: func(_ string, args ...string) (string, int, error) {
				if args[1] == tc.broken {
					return "ActiveState=failed\nResult=exit-code\nExecMainStatus=1\nInactiveExitTimestamp=n/a\n", 0, nil
				}
				return "ActiveState=inactive\nResult=success\nExecMainStatus=0\nInactiveExitTimestamp=Wed\n", 0, nil
			}}
			if tc.selection != "" {
				path := sys.Path("/etc/haproxy/geoip/selection.json")
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.selection), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			p := parts["healthcheck/status"]
			b := &Builder{Set: mustSetWith(t, repoRoot(t), p, map[string]any{"status_check_fail_on_error": true}), Sys: sys}
			for _, empty := range []string{"status_check_systemd_failed_unique", "status_check_managed_artifacts_outdated",
				"status_check_package_failed", "status_check_docker_failed_unique"} {
				b.Set.SetFact(empty, []any{})
			}
			err := engine.NewRun(engine.Plan, sys, nil).Do("status", pick(t, p.Build(b),
				"Status check | prepare scheduled oneshot jobs", "Status check | inspect scheduled oneshot results",
				"Status check | inspect timer schedules", "Status check | collect failed scheduled oneshot jobs",
				"Status check | collect scheduled oneshot jobs that have not run yet", "Status check | summary for scheduled oneshot jobs",
				"Status check | fail if there are problems (optional)"))
			if (err != nil) != tc.fails {
				t.Fatalf("err %v", err)
			}
		})
	}
}
