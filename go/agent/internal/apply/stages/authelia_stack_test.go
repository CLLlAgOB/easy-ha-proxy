package stages

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

const stackDir = "opt/easy-ha-proxy/authelia"

// stackHost is a gateway in a temporary directory: commands are recorded, and
// one whose text contains fail ends with failCode.
type stackHost struct {
	root     string
	calls    []string
	fail     string
	failCode int
	version  string
	// relayAsked is whether a relay on the former scripts was looked for
	// while they were still there.
	relayAsked bool
	extra      map[string]any
}

func newStackHost(t *testing.T) *stackHost {
	h := &stackHost{root: t.TempDir(), version: "4.39.28", failCode: 1, extra: map[string]any{}}
	for _, dir := range []string{"opt/authelia/mail_relay.d", "opt/easy-ha-proxy", "etc/systemd/system", "etc/sysctl.d", "etc/logrotate.d",
		"etc/rsyslog.d", "etc/apparmor.d/local", "etc/haproxy", "usr/local/sbin", "usr/local/bin", "var/lib", "var/log"} {
		if err := os.MkdirAll(filepath.Join(h.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *stackHost) path(name string) string { return filepath.Join(h.root, name) }

func (h *stackHost) has(name string) bool {
	_, err := os.Lstat(h.path(name))
	return err == nil
}

func (h *stackHost) write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(h.path(name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// former puts the files where earlier releases kept them.
func (h *stackHost) former(t *testing.T) {
	h.write(t, "opt/authelia/docker-compose.yml", "services: {}\n")
	h.write(t, "opt/authelia/.env", "SMTP_SERVER=\"old.example.com\"\n")
	h.write(t, "opt/authelia/mail_relay.d/10-trust.sh", "true\n")
}

func (h *stackHost) formerLeft() bool {
	return h.has("opt/authelia/docker-compose.yml") || h.has("opt/authelia/.env") || h.has("opt/authelia/mail_relay.d")
}

func (h *stackHost) run(t *testing.T, mode engine.Mode, part string) (*engine.Run, error) {
	t.Helper()
	h.calls = nil
	sys := &engine.System{Root: h.root,
		LookupUser:  func(string) (int, error) { return os.Getuid(), nil },
		LookupGroup: func(string) (int, error) { return os.Getgid(), nil }}
	sys.Exec = func(name string, args ...string) (string, int, error) {
		line := name + " " + strings.Join(args, " ")
		h.calls = append(h.calls, line)
		if strings.Contains(line, "up -d --no-deps --force-recreate mail_relay") {
			h.relayAsked = h.has("opt/authelia/mail_relay.d")
		}
		if h.fail != "" && strings.Contains(line, h.fail) {
			return "the command failed", h.failCode, nil
		}
		if strings.Contains(line, ".State.Status") {
			return "running", 0, nil
		}
		if name == "getent" {
			return args[1] + ":x:19010:19010::/nonexistent:/usr/sbin/nologin", 0, nil
		}
		if name == "timedatectl" {
			return "yes", 0, nil
		}
		if strings.Contains(line, "systemctl is-active") {
			return "active", 0, nil
		}
		if strings.Contains(line, "systemctl is-enabled") {
			return "enabled", 0, nil
		}
		return "", 0, nil
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "ansible", "authelia.yml"))
	if err != nil {
		t.Fatal(err)
	}
	example, err := pyyaml.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	extra := map[string]any{}
	example.(*pyyaml.Map).Each(func(key, value any) { extra[key.(string)] = value })
	for k, v := range map[string]any{
		"authelia_enabled": true, "authelia_version": h.version, "root_domain": "example.test", "sites": []any{},
		"authelia_default_policy": "deny", "authelia_session_secret": "s", "authelia_storage_key": "k", "authelia_jwt_secret": "j", "authelia_users": map[string]any{},
	} {
		extra[k] = v
	}
	for k, v := range h.extra {
		extra[k] = v
	}
	p := parts[part]
	b := &Builder{Set: mustSetWith(t, repoRoot(t), p, extra), Sys: sys, Shared: map[string]any{},
		RoleDir: filepath.Join(repoRoot(t), "ansible", "roles", p.Role)}
	var steps []engine.Step
	for _, s := range p.Build(b) {
		// The first belongs to the configuration directory, the second needs
		// a listening Authelia.
		if s.Name == "Ensure the managed mail notification state exists" || strings.HasPrefix(s.Name, "Wait for Authelia") {
			continue
		}
		steps = append(steps, s)
	}
	if b.err != nil {
		t.Fatal(b.err)
	}
	r := engine.NewRun(mode, sys, nil)
	return r, r.Do(part, steps)
}

func (h *stackHost) called(text string) bool {
	return strings.Contains(strings.Join(h.calls, "\n"), text)
}

// recreated is whether the stack was brought up with new containers; the
// relay's spool script has an "up" of its own.
func (h *stackHost) recreated() bool {
	for _, call := range h.calls {
		if !strings.HasPrefix(call, "/bin/bash") && strings.Contains(call, " up --detach") && strings.Contains(call, "--force-recreate") {
			return true
		}
	}
	return false
}

// The Authelia container can write to /opt/authelia. Compose, run there
// without a file name, would start whatever compose.yaml or override file the
// container left.
func TestComposeNeverReadsTheDirectoryTheContainerWrites(t *testing.T) {
	const file = "docker compose -f /opt/easy-ha-proxy/authelia/docker-compose.yml "
	seen := 0
	for _, part := range []string{"authelia/install", "authelia/config", "authelia/update", "authelia/daemons"} {
		h := newStackHost(t)
		h.former(t)
		if _, err := h.run(t, engine.Apply, part); err != nil {
			t.Fatalf("%s: %v", part, err)
		}
		for _, call := range h.calls {
			if strings.Contains(call, "-C /opt/authelia") || strings.Contains(call, "--project-directory") {
				t.Errorf("%s runs in the container's directory: %s", part, call)
			}
			seen += strings.Count(call, "docker compose ")
			if strings.Count(call, "docker compose ") != strings.Count(call, file) {
				t.Errorf("%s runs Compose without its file:\n%s", part, call)
			}
		}
		for name, mode := range map[string]os.FileMode{"docker-compose.yml": 0o640, ".env": 0o600, "mail_relay.d/10-trust.sh": 0o644} {
			info, err := os.Lstat(h.path(stackDir + "/" + name))
			if err != nil {
				t.Errorf("%s: %v", part, err)
			} else if info.Mode() != mode {
				t.Errorf("%s: %s is %v, want %v", part, name, info.Mode(), mode)
			}
		}
	}
	if seen < 8 {
		t.Fatalf("only %d Compose commands were seen", seen)
	}
}

// Whatever command moves the files, the unit that reads them follows, and the
// former ones go only after the containers run from the new place.
func TestTheFormerStackGoesAfterTheContainersMoved(t *testing.T) {
	for _, part := range []string{"authelia/install", "authelia/update"} {
		t.Run(part, func(t *testing.T) {
			h := newStackHost(t)
			h.former(t)
			h.fail = "docker compose"
			if _, err := h.run(t, engine.Apply, part); err == nil {
				t.Fatal("a failed Compose command must end the run")
			}
			if !h.has("opt/authelia/docker-compose.yml") || !h.has("opt/authelia/.env") {
				t.Fatal("the former files went before the containers moved")
			}

			h.fail = ""
			if _, err := h.run(t, engine.Apply, part); err != nil {
				t.Fatal(err)
			}
			if !h.recreated() {
				t.Fatalf("the retry does not recreate the containers:\n%s", strings.Join(h.calls, "\n"))
			}
			if h.formerLeft() || h.has(autheliaOwedPath) {
				t.Fatal("the former files or the note are left after a complete run")
			}
			if !h.relayAsked {
				t.Error("a relay that is switched off keeps the former scripts")
			}
			unit, err := os.ReadFile(h.path("etc/systemd/system/authelia-configd.service"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"AUTHELIA_COMPOSE_FILE=/opt/easy-ha-proxy/authelia/docker-compose.yml",
				"AUTHELIA_ENV_FILE=/opt/easy-ha-proxy/authelia/.env"} {
				if !strings.Contains(string(unit), want) {
					t.Errorf("the unit lacks %s", want)
				}
			}
			if !strings.Contains(string(unit), "ReadWritePaths=/opt/authelia /opt/easy-ha-proxy/authelia ") {
				t.Error("the unit cannot write the new directory")
			}

			if _, err := h.run(t, engine.Apply, part); err != nil {
				t.Fatal(err)
			}
			if h.recreated() {
				t.Error("a run that changes nothing recreates the containers")
			}
			r, err := h.run(t, engine.Plan, part)
			if err != nil {
				t.Fatal(err)
			}
			files := []string{"Deploy Authelia configuration", "Create the directory of the Authelia Compose stack",
				"Render .env file for Authelia docker stack", "Create the mail relay start-up scripts directory",
				"Install the mail relay trust settings", "Deploy Authelia docker-compose.yml",
				"Remove the former copy of the Authelia stack's files"}
			for _, res := range r.Results {
				// Packages, units and ACLs are not kept by this host.
				if res.Status == "would_change" && slices.Contains(files, res.Step) {
					t.Errorf("still to do after two runs: %s: %s", res.Step, res.Summary)
				}
			}
		})
	}
}

func TestADaemonsUpdateLeavesTheFormerStackToTheContainers(t *testing.T) {
	h := newStackHost(t)
	h.former(t)
	if _, err := h.run(t, engine.Apply, "authelia/daemons"); err != nil {
		t.Fatal(err)
	}
	if !h.has("opt/authelia/docker-compose.yml") || !h.has(autheliaOwedPath) {
		t.Fatal("the containers have not moved yet")
	}
	if h.called("docker compose") {
		t.Fatal("a daemons update touched the containers")
	}
	if _, err := h.run(t, engine.Apply, "authelia/update"); err != nil {
		t.Fatal(err)
	}
	if !h.recreated() || h.formerLeft() {
		t.Fatal("the containers update did not finish the move")
	}
}

// A configuration Authelia refuses must neither replace the one in use nor
// look applied to the next run.
func TestARefusedAutheliaConfigurationIsNotInstalled(t *testing.T) {
	h := newStackHost(t)
	if _, err := h.run(t, engine.Apply, "authelia/install"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(h.path("opt/authelia/configuration.yml"))
	if err != nil {
		t.Fatal(err)
	}
	h.extra["authelia_session_inactivity"] = "30 minuten"
	h.fail = "/config/.configuration.yml"
	for range 2 {
		_, err := h.run(t, engine.Apply, "authelia/install")
		if err == nil || !strings.Contains(err.Error(), "refused the new configuration.yml") {
			t.Fatalf("error: %v", err)
		}
		if after, _ := os.ReadFile(h.path("opt/authelia/configuration.yml")); string(after) != string(before) {
			t.Fatal("the refused configuration replaced the one in use")
		}
		if h.called("up --detach") {
			t.Fatal("the containers were touched")
		}
	}
	h.fail = ""
	if _, err := h.run(t, engine.Apply, "authelia/install"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(h.path("opt/authelia/configuration.yml")); !strings.Contains(string(after), "30 minuten") {
		t.Fatal("an accepted configuration was not installed")
	}
}

// Docker's own failure is no verdict on the file: it is asked again.
func TestTheConfigurationCheckRepeatsAfterDockerFailures(t *testing.T) {
	delay := autheliaValidateDelay
	autheliaValidateDelay = time.Millisecond
	t.Cleanup(func() { autheliaValidateDelay = delay })
	h := newStackHost(t)
	h.fail, h.failCode = "/config/.configuration.yml", 125
	_, err := h.run(t, engine.Apply, "authelia/install")
	if err == nil || !strings.Contains(err.Error(), "could not be checked") {
		t.Fatalf("error: %v", err)
	}
	asked := 0
	for _, call := range h.calls {
		if strings.Contains(call, h.fail) {
			asked++
		}
	}
	if asked != 4 || h.has("opt/authelia/configuration.yml") {
		t.Fatalf("asked %d times, file installed: %v", asked, h.has("opt/authelia/configuration.yml"))
	}
}

// A containers-only update brings a new Authelia, which must accept the
// configuration before the running one is stopped.
func TestAContainersUpdateChecksTheConfigurationFirst(t *testing.T) {
	h := newStackHost(t)
	if _, err := h.run(t, engine.Apply, "authelia/install"); err != nil {
		t.Fatal(err)
	}
	h.version, h.fail = "4.40.0", "config validate"
	if _, err := h.run(t, engine.Apply, "authelia/update"); err == nil {
		t.Fatal("the new Authelia refused the configuration, the update went on")
	}
	if !h.called("authelia/authelia:4.40.0 authelia config validate --config /config/configuration.yml") {
		t.Errorf("not checked with the new image:\n%s", strings.Join(h.calls, "\n"))
	}
	for _, call := range h.calls {
		if strings.Contains(call, " up ") || strings.Contains(call, "docker stop") {
			t.Errorf("touched the running stack: %s", call)
		}
	}
}

// The script itself, against a fake docker.
func TestARelayOnTheFormerScriptsIsTakenAway(t *testing.T) {
	h := newStackHost(t)
	// The Authelia container can hide the directory, not the mount.
	if err := os.RemoveAll(h.path("opt/authelia/mail_relay.d")); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"authelia/install", "authelia/reconcile", "authelia/update"} {
		if _, err := h.run(t, engine.Apply, part); err != nil {
			t.Fatal(err)
		}
	}
	script := ""
	for _, call := range h.calls {
		if strings.Contains(call, "docker rm mail_relay") {
			script = strings.TrimPrefix(call, "/bin/bash -c ")
		}
	}
	if script == "" {
		t.Fatal("the relay was not looked at")
	}
	for name, tc := range map[string]struct{ mounts, running, want string }{
		"no relay":           {"", "", ""},
		"from the new place": {"/opt/easy-ha-proxy/authelia/mail_relay.d /spool", "true", ""},
		"stopped":            {"/spool /opt/authelia/mail_relay.d", "false", "rm mail_relay"},
		"delivering": {"/opt/authelia/mail_relay.d /spool", "true",
			"compose -f /opt/easy-ha-proxy/authelia/docker-compose.yml --profile mail-relay up -d --no-deps --force-recreate mail_relay"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fake := "#!/bin/sh\ncase \"$*\" in\n*.Mounts*) [ -n \"$MOUNTS\" ] || exit 1; echo \"$MOUNTS \" ;;\n" +
				"*.State.Running*) echo \"$RUNNING\" ;;\n*) echo \"$*\" >> \"$LOG\" ;;\nesac\n"
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/bash", "-c", strings.ReplaceAll(script, "/run/easy-ha-proxy/", dir+"/run/"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "MOUNTS="+tc.mounts, "RUNNING="+tc.running, "LOG="+dir+"/log")
			out, err := cmd.CombinedOutput()
			done, _ := os.ReadFile(filepath.Join(dir, "log"))
			if err != nil || strings.TrimSpace(string(done)) != tc.want || strings.HasSuffix(strings.TrimSpace(string(out)), "moved") != (tc.want != "") {
				t.Fatalf("%v, output %q, docker did %q", err, out, done)
			}
		})
	}
}

func TestTheRefusalKeepsCredentialsOut(t *testing.T) {
	out := withoutCredentials("option 'default_policy' is wrong\nsession.secret: hunter2\n\nthe end")
	if strings.Contains(out, "hunter2") || !strings.Contains(out, "default_policy") || !strings.Contains(out, "the end") {
		t.Fatalf("%q", out)
	}
}
