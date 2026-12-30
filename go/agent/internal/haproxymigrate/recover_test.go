package haproxymigrate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const serverStates = "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n" +
	"36 target 1 main 127.0.0.1 2 8 17 100 10 15 3 4 6 0 0 0 - 1025 - 0 0 - - 0\n"

const (
	temporaryPeer = "    peer migration-aaaaaaaaaaaa 127.0.0.1:12345\n"
	recoveryID    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// stoppedUpdate is a gateway where a patch update stopped while it replaced
// the package: the daemons are paused, services may not be started by package
// scripts, the temporary peer is in the configuration.
type stoppedUpdate struct {
	t        *testing.T
	e        *Engine
	h        *fakeHost
	original string
	active   map[string]bool
	packages map[string]string
	boot     string
	clock    time.Time
	health   func() error
	apt      func() (CmdResult, error)
	dpkg     func() CmdResult
	commands []string
	tables   map[string]error // by socket name
}

func newStoppedUpdate(t *testing.T) *stoppedUpdate {
	saveMigGlobals(t)
	oldBoot := bootIDFunc
	t.Cleanup(func() { bootIDFunc = oldBoot })
	requireRootOwner = false
	dir := t.TempDir()
	s := &stoppedUpdate{t: t, boot: "boot-1", clock: time.Unix(1_800_000_000, 0),
		active:   map[string]bool{"haproxy.service": true, "easy-ha-proxy-haproxy-seed-aaaaaaaaaaaa-1.service": true},
		packages: map[string]string{"haproxy": "2.8.30-2"},
		original: testConfig + "backend target\n    server main 127.0.0.1:1025\n",
		tables:   map[string]error{}}
	s.health = func() error { return nil }
	s.apt = func() (CmdResult, error) { s.packages["haproxy"] = "2.8.30-1"; return CmdResult{}, nil }
	s.dpkg = func() CmdResult { return CmdResult{} }
	bootIDFunc = func() string { return s.boot }
	engineBinaryFunc = func() (string, error) { return filepath.Join(dir, "running-agent"), nil }
	s.write(filepath.Join(dir, "running-agent"), "agent")
	nowFunc = func() time.Time { return s.clock }
	sleepFunc = func(d time.Duration) { s.clock = s.clock.Add(d) }
	pid := 10
	runtimeInfoFunc = func(string) (map[string]string, error) {
		pid++
		return map[string]string{"Version": "2.8.30", "Pid": string(rune(pid))}, nil
	}
	runtimeCmdFunc = func(string, string) (string, error) { return serverStates, nil }
	tableRowsFunc = func(socket, _ string) ([]TableRow, error) { return nil, s.tables[filepath.Base(socket)] }

	s.h = &fakeHost{activeFn: func(u string) bool { return s.active[u] }}
	s.h.serviceFn = func(action, unit string) error {
		s.active[unit] = action != "stop"
		return nil
	}
	s.h.pkgsFn = func() (map[string]string, error) {
		out := map[string]string{}
		for k, v := range s.packages {
			out[k] = v
		}
		return out, nil
	}
	s.h.cmdFn = func(args []string, _ CmdOpts) (CmdResult, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.Contains(line, "--configure"):
			s.commands = append(s.commands, "configure")
			return s.dpkg(), nil
		case strings.Contains(line, "--yes"):
			s.commands = append(s.commands, "install")
			return s.apt()
		}
		return CmdResult{}, nil
	}
	p := DefaultPaths()
	p.Root = filepath.Join(dir, "state")
	p.Lock = filepath.Join(dir, "lock")
	p.ControlState = filepath.Join(dir, "control.json")
	for path, name := range map[*string]string{&p.Config: "haproxy.cfg", &p.Variables: "vars.yml", &p.Policy: "policy-rc.d",
		&p.Repository: "repo.list", &p.Priorities: "pin", &p.SigningKey: "key.asc", &p.ServerState: "server-state",
		&p.Binary: "haproxy", &p.BootUnit: "system/recover.service"} {
		*path = filepath.Join(dir, name)
	}
	s.e = NewEngine(&p, s.h)
	s.e.HealthHook = func() error { return s.health() }
	s.e.Directory = filepath.Join(p.Root, recoveryID)
	for _, d := range []string{p.Root, s.e.Directory} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s.write(p.Config, s.original)
	s.write(p.Variables, "root_domain: example.test\n")
	s.write(p.Binary, "binary")
	digest := s.h.saveBinary(t, p.Binary)
	files := map[string]string{"haproxy-old.deb": "old", "baseline-haproxy": "binary", "recover-agent": "agent", "haproxy.deb": "new"}
	for name, text := range files {
		s.write(filepath.Join(s.e.Directory, name), text)
	}
	s.e.Patch = true
	s.e.State = map[string]any{"format": 1, "kind": "patch", "id": recoveryID, "machine": strings.Repeat("m", 64),
		"architecture": "amd64", "created_at": unixNowFloat(), "files": map[string]any{}, "engine_digest": bytesDigest([]byte("agent")),
		"old_package": "haproxy", "old_version": "2.8.30-1", "old_runtime_version": "2.8.30", "target_runtime_version": "2.8.30",
		"old_digest": bytesDigest([]byte("old")), "old_binary_digest": digest, "holds": []any{"haproxy"},
		"target_packages": pkgRecordsToAny([]PackageRecord{{Package: "haproxy", Version: "2.8.30-2", SHA256: bytesDigest([]byte("new"))}}),
		"extra_packages":  []any{}, "tls_was_installed": true, "layout": map[string]any{"cluster": "bancluster", "local": "ha-local", "port": 10240, "tables": map[string]any{"tbl_ban": ""}}}
	for _, path := range []string{p.Config, p.Variables, p.ServerState, p.Policy, p.Repository, p.Priorities, p.SigningKey} {
		s.must(s.e.backup(path))
	}
	s.must(s.e.arm("apply"))
	s.e.State["resume_units"] = []any{"easy-ha-proxy-guardd.service", "haproxy-controld.service", "certbot.timer"}
	s.must(s.e.snapshot(""))
	s.must(s.e.dumpServers())
	s.e.State["seed_name"], s.e.State["seed_port"] = "migration-aaaaaaaaaaaa", 12345
	s.must(s.e.put(p.Config, []byte(s.seeded()), 0o600, os.Getuid(), os.Getgid()))
	s.e.State["seed_ready"], s.e.State["config_modified"], s.e.State["packages_touched"] = true, true, true
	s.must(s.e.policyBlock())
	s.must(s.e.save("installing_target"))
	return s
}

func (f *fakeHost) saveBinary(t *testing.T, path string) string {
	digest, err := fileDigest(path)
	if err != nil {
		t.Fatal(err)
	}
	f.workerDig = digest
	return digest
}

func (s *stoppedUpdate) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s *stoppedUpdate) write(path, text string) {
	s.t.Helper()
	s.must(os.WriteFile(path, []byte(text), 0o600))
}

func (s *stoppedUpdate) seeded() string {
	line := "    peer ha-local 127.0.0.1:10240\n"
	return strings.Replace(s.original, line, line+temporaryPeer, 1)
}

func (s *stoppedUpdate) recover(unattended bool) (map[string]any, error) {
	engine := NewEngine(&s.e.Paths, s.h)
	engine.HealthHook = s.e.HealthHook
	sum, err := engine.Recover(recoveryID, unattended)
	s.e.State = engine.State
	return sum, err
}

// settled checks everything a finished rollback has to leave behind.
func (s *stoppedUpdate) settled(config string) {
	s.t.Helper()
	p := s.e.Paths
	if raw, _ := os.ReadFile(p.Config); string(raw) != config {
		s.t.Errorf("configuration:\n%s", raw)
	}
	if lexists(p.Policy) || lexists(p.BootUnit) || lexists(s.e.bootLink()) {
		s.t.Error("the temporary service block or the unit for a restart is left")
	}
	for _, unit := range []string{"easy-ha-proxy-guardd.service", "haproxy-controld.service", "certbot.timer"} {
		if !s.active[unit] {
			s.t.Errorf("%s is stopped", unit)
		}
	}
	if err := NewEngine(&p, s.h).checkPreviousOperations(); err != nil {
		s.t.Errorf("the next update is refused: %v", err)
	}
}

func (s *stoppedUpdate) public() map[string]any {
	raw, err := os.ReadFile(filepath.Join(s.e.Paths.Root, "last-update.json"))
	s.must(err)
	var out map[string]any
	s.must(json.Unmarshal(raw, &out))
	return out
}

func TestAnOperatorRecoversAfterTheWatchdogGaveUp(t *testing.T) {
	s := newStoppedUpdate(t)
	broken := errors.New("Authelia is down")
	s.health = func() error { return broken }
	for i := 1; i <= unattendedAttempts; i++ {
		if _, err := s.recover(true); err == nil {
			t.Fatalf("attempt %d succeeded", i)
		}
		if got := s.public(); got["phase"] != "rollback_failed" || got["rollback_failure"] != broken.Error() {
			t.Fatalf("attempt %d: %v", i, got)
		}
	}
	// A fresh failure before the policy is restored must not leave it blocked.
	s.must(s.e.policyBlock())
	s.active["easy-ha-proxy-guardd.service"], s.active["haproxy-controld.service"] = false, false
	sum, err := s.recover(true)
	if err != nil || sum["phase"] != "recovery_exhausted" {
		t.Fatalf("the watchdog does not give up: %v %v", sum, err)
	}
	if !s.active["easy-ha-proxy-guardd.service"] || !s.active["haproxy-controld.service"] || !s.active["certbot.timer"] || lexists(s.e.Paths.Policy) {
		t.Fatal("the gateway was left without its services")
	}
	// The operator's own failed try gives the services back too.
	if _, err := s.recover(false); err == nil || !s.active["easy-ha-proxy-guardd.service"] || lexists(s.e.Paths.Policy) {
		t.Fatalf("operator's failed try: %v", err)
	}
	s.health = func() error { return nil }
	sum, err = s.recover(false)
	if err != nil || sum["phase"] != "rolled_back" || sum["rollback_verified"] != true || sum["rollback_failure"] != nil {
		t.Fatalf("recover: %v %v", sum, err)
	}
	s.settled(s.original)
}

func TestAFailedReinstallGivesTheServicesBack(t *testing.T) {
	s := newStoppedUpdate(t)
	s.active["easy-ha-proxy-guardd.service"], s.active["haproxy-controld.service"] = true, true
	s.apt = func() (CmdResult, error) {
		if s.active["easy-ha-proxy-guardd.service"] || s.active["haproxy-controld.service"] || !lexists(s.e.Paths.Policy) {
			t.Error("the package is replaced under running services")
		}
		return CmdResult{Code: 100}, errors.New("no space left on device")
	}
	if _, err := s.recover(false); err == nil {
		t.Fatal("the rollback succeeded without a package")
	}
	if !s.active["easy-ha-proxy-guardd.service"] || !s.active["haproxy-controld.service"] || !s.active["certbot.timer"] || lexists(s.e.Paths.Policy) {
		t.Fatal("the gateway was left without its services")
	}
	if got := s.public(); got["phase"] != "rollback_failed" {
		t.Fatalf("published: %v", got)
	}
	if !slices.ContainsFunc(s.h.cmdCalls, func(argv []string) bool { return slices.Contains(argv, "hold") }) {
		t.Fatal("the package is left without its hold")
	}
}

// An operator's try may be cut off like any other.
func TestAnOperatorsTryIsGuardedByAnAgentThatCanFinishIt(t *testing.T) {
	s := newStoppedUpdate(t)
	// Stopped by an earlier release: no unit for a restart, no boot id.
	s.must(os.Remove(s.e.Paths.BootUnit))
	delete(s.e.State, "boot_id")
	s.e.State["recovery_attempts"] = unattendedAttempts
	s.must(s.e.save("recovery_exhausted"))
	s.write(filepath.Join(filepath.Dir(s.e.Paths.Config), "running-agent"), "a later agent")
	s.h.watchdogs = nil
	s.apt = func() (CmdResult, error) {
		unit, _ := os.ReadFile(s.e.Paths.BootUnit)
		if !slices.Equal(s.h.watchdogs, []string{"operator-agent"}) || !strings.Contains(string(unit), "/operator-agent haproxy-migrate recover --watchdog") {
			t.Errorf("nothing would finish this try: %v\n%s", s.h.watchdogs, unit)
		}
		journal := NewEngine(&s.e.Paths, s.h)
		s.must(journal.load(recoveryID))
		if intVal(journal.State["recovery_attempts"]) != 0 {
			t.Error("the watchdog would give up at once")
		}
		s.packages["haproxy"] = "2.8.30-1"
		return CmdResult{}, nil
	}
	if sum, err := s.recover(false); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	s.settled(s.original)
}

func TestAChangeWaitingForConfirmationIsNotInterrupted(t *testing.T) {
	s := newStoppedUpdate(t)
	s.e.release()
	s.must(s.e.save("recovery_exhausted"))
	if raw, _ := os.ReadFile(s.e.Paths.Config); string(raw) != s.original {
		t.Fatalf("the temporary peer would get into the next change:\n%s", raw)
	}
	s.write(s.e.Paths.ControlState, `{"state":"pending_confirmation"}`)
	if _, err := s.recover(false); err == nil || !s.active["haproxy-controld.service"] {
		t.Fatalf("interrupted: %v", err)
	}
	s.write(s.e.Paths.ControlState, `{"state":"confirmed"}`)
	if _, err := s.recover(false); err != nil {
		t.Fatal(err)
	}
	s.settled(s.original)
}

func TestARestartedHostFinishesTheRollback(t *testing.T) {
	s := newStoppedUpdate(t)
	unit, err := os.ReadFile(s.e.Paths.BootUnit)
	s.must(err)
	if !strings.Contains(string(unit), "recover-agent haproxy-migrate recover --watchdog --id "+recoveryID+"\n") || !lexists(s.e.bootLink()) {
		t.Fatalf("nothing would run after a restart:\n%s", unit)
	}
	s.boot = "boot-2"
	s.e.State["recovery_attempts"], s.e.State["recovery_boot"] = unattendedAttempts, "boot-1"
	s.must(s.e.save(""))
	seed := "easy-ha-proxy-haproxy-seed-aaaaaaaaaaaa-1.service"
	delete(s.active, seed)
	plain := s.h.serviceFn
	s.h.serviceFn = func(action, unit string) error {
		if unit == seed {
			return errors.New("the unit is not loaded")
		}
		return plain(action, unit)
	}
	s.active["easy-ha-proxy-guardd.service"], s.active["haproxy-controld.service"] = true, true
	s.tables["seed.sock"], s.tables["admin.sock"] = errors.New("no such file"), errors.New("other tables")
	// The containers need a minute after a restart.
	ready := s.clock.Add(time.Minute)
	s.health = func() error {
		if s.clock.Before(ready) {
			return errors.New("the panel is starting")
		}
		return nil
	}
	sum, err := s.recover(true)
	if err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	if s.e.State["cleanup_warning"] != nil {
		t.Fatalf("cleanup: %v", s.e.State["cleanup_warning"])
	}
	if len(strSlice(s.e.State["recovery_warnings"])) != 1 {
		t.Fatalf("warnings: %v", s.e.State["recovery_warnings"])
	}
	s.settled(s.original)
}

func TestALostPeerDoesNotStopTheRollback(t *testing.T) {
	s := newStoppedUpdate(t)
	delete(s.active, "easy-ha-proxy-haproxy-seed-aaaaaaaaaaaa-1.service")
	s.tables["seed.sock"] = errors.New("no such file")
	if sum, err := s.recover(true); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	s.settled(s.original)
}

func TestTheServingPeerStaysInTheConfigurationUntilTheTablesAreBack(t *testing.T) {
	s := newStoppedUpdate(t)
	var reloaded []bool
	plain := s.h.serviceFn
	s.h.serviceFn = func(action, unit string) error {
		if action == "reload" {
			raw, _ := os.ReadFile(s.e.Paths.Config)
			reloaded = append(reloaded, strings.Contains(string(raw), temporaryPeer))
		}
		return plain(action, unit)
	}
	if _, err := s.recover(true); err != nil || !slices.Equal(reloaded, []bool{true, false}) {
		t.Fatalf("reloads with the peer: %v %v", reloaded, err)
	}
	s.settled(s.original)
}

func TestAConfigurationAppliedMeanwhileIsKept(t *testing.T) {
	s := newStoppedUpdate(t)
	newer := strings.Replace(s.original, "backend target", "# a site added since\nbackend target", 1)
	s.write(s.e.Paths.Config, strings.Replace(s.seeded(), "backend target", "# a site added since\nbackend target", 1))
	s.write(s.e.Paths.Variables, "root_domain: example.test\nsaved_in_the_panel: true\n")
	// The first try fails; the second one must not take the kept file for its own.
	s.health = func() error { return errors.New("Authelia is down") }
	if _, err := s.recover(false); err == nil {
		t.Fatal("the first try succeeded")
	}
	s.health = func() error { return nil }
	if sum, err := s.recover(false); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	s.settled(newer)
	if raw, _ := os.ReadFile(s.e.Paths.Variables); !strings.Contains(string(raw), "saved_in_the_panel") {
		t.Fatal("the settings saved meanwhile are lost")
	}
}

func TestSettingsSavedMeanwhileKeepOnlyTheOldBranch(t *testing.T) {
	s := newStoppedUpdate(t)
	written, err := s.e.migrationVariables([]byte("root_domain: example.test\n"))
	s.must(err)
	s.must(s.e.put(s.e.Paths.Variables, written, 0o600, os.Getuid(), os.Getgid()))
	s.write(s.e.Paths.Variables, string(written)+"saved_in_the_panel: true\n")
	if sum, err := s.recover(false); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	if raw, _ := os.ReadFile(s.e.Paths.Variables); string(raw) != "root_domain: example.test\nsaved_in_the_panel: true\n" {
		t.Fatalf("settings:\n%s", raw)
	}
	got, err := copyVariables([]byte("b: new\nc: 1\n"), []byte("a: x\nb: old\n"), "b")
	if err != nil || string(got) != "b: old\nc: 1\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestServerStatesSetMeanwhileAreKept(t *testing.T) {
	for _, kind := range []string{"released", "rebooted", "earlier release"} {
		s := newStoppedUpdate(t)
		switch kind {
		case "rebooted":
			s.boot = "boot-2"
		case "earlier release":
			delete(s.e.State, "boot_id")
			s.must(s.e.save("recovery_exhausted"))
			s.active["haproxy-controld.service"] = true
		default:
			s.e.release()
			s.must(s.e.save("recovery_exhausted"))
		}
		ready := strings.Replace(serverStates, " 2 8 17 ", " 2 0 50 ", 1)
		runtimeCmdFunc = func(string, string) (string, error) { return ready, nil }
		if _, err := s.recover(false); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		s.settled(s.original)
	}
}

func TestAnInterruptedDpkgIsSettledBeforeTheReinstall(t *testing.T) {
	s := newStoppedUpdate(t)
	delete(s.packages, "haproxy") // half-configured
	running, interrupted := 3, true
	s.dpkg = func() CmdResult {
		if !lexists(s.e.Paths.Policy) {
			t.Error("package scripts may restart HAProxy")
		}
		if running--; running > 0 {
			return CmdResult{Code: 2, Stderr: "dpkg: error: dpkg frontend lock was locked by another process with pid 271"}
		}
		interrupted = false
		return CmdResult{Code: 1, Stderr: "dpkg: error processing package haproxy (--configure)"}
	}
	s.apt = func() (CmdResult, error) {
		if interrupted {
			return CmdResult{Code: 100}, errors.New("dpkg was interrupted")
		}
		s.packages["haproxy"] = "2.8.30-1"
		return CmdResult{}, nil
	}
	if sum, err := s.recover(true); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
	if want := []string{"configure", "configure", "configure", "install"}; !slices.Equal(s.commands, want) {
		t.Fatalf("commands: %v", s.commands)
	}
	s.settled(s.original)
}

// apt-get fails on a package stopped while it was removed or unpacked, with
// messages such as "No file name for haproxy".
func TestDamagedPackagesAreRepairedBeforeTheReinstall(t *testing.T) {
	s := newStoppedUpdate(t)
	s.e.Patch = false
	s.e.State["tls_was_installed"] = false
	s.e.State["kind"] = "migration"
	s.e.State["extra_packages"] = pkgRecordsToAny([]PackageRecord{{Package: "libjemalloc2", Version: "1", SHA256: bytesDigest([]byte("lib"))}})
	s.write(filepath.Join(s.e.Directory, "libjemalloc2.deb"), "lib")
	s.must(s.e.save(""))
	status := map[string]string{"haproxy": "half-configured", "haproxy-awslc": "half-installed", "libssl-awslc": "unpacked", "libjemalloc2": "half-installed"}
	plain := s.h.cmdFn
	s.h.cmdFn = func(args []string, o CmdOpts) (CmdResult, error) {
		last := args[len(args)-1]
		switch {
		case args[0] == "/usr/bin/dpkg-query" && strings.Contains(args[2], "Status-Status"):
			return CmdResult{Stdout: status[last]}, nil
		case slices.Contains(args, "--remove"):
			delete(status, last)
			return CmdResult{}, nil
		case args[0] == "/usr/bin/dpkg" && slices.Contains(args, "--install"):
			if len(status) != 1 || filepath.Base(last) != "haproxy-old.deb" {
				t.Errorf("%q while %v are left", args, status)
			}
			status["haproxy"] = "installed"
			return CmdResult{}, nil
		case slices.Contains(args, "--yes"):
			if len(status) != 1 || status["haproxy"] != "installed" || slices.Contains(args, "libjemalloc2-") {
				t.Errorf("apt-get would fail on %v: %q", status, args)
			}
		}
		return plain(args, o)
	}
	if sum, err := s.recover(true); err != nil || sum["phase"] != "rolled_back" {
		t.Fatalf("recover: %v %v", sum, err)
	}
}

func TestAConfigurationLostWithThePackageComesBack(t *testing.T) {
	for _, written := range []bool{true, false} {
		s := newStoppedUpdate(t)
		if !written {
			delete(s.e.State["written_files"].(map[string]any), s.e.Paths.Config)
			s.e.State["seed_ready"], s.e.State["config_modified"] = false, false
			s.must(s.e.save(""))
		}
		s.must(os.Remove(s.e.Paths.Config))
		if sum, err := s.recover(true); err != nil || sum["phase"] != "rolled_back" {
			t.Fatalf("written=%v: %v %v", written, sum, err)
		}
		s.settled(s.original)
	}
}

func TestAnUpdateWithoutGuardsChangesNothingAndSettles(t *testing.T) {
	s := newStoppedUpdate(t)
	s.must(os.RemoveAll(filepath.Dir(s.e.Paths.BootUnit)))
	s.write(filepath.Dir(s.e.Paths.BootUnit), "not a directory")
	if err := s.e.arm("apply"); err == nil {
		t.Fatal("an update began without anything to finish it after a restart")
	}
}

func TestASettledOperationPublishesItsResultAgain(t *testing.T) {
	s := newStoppedUpdate(t)
	s.must(s.e.save("target_verified"))
	stale, err := os.ReadFile(filepath.Join(s.e.Paths.Root, "last-update.json"))
	s.must(err)
	s.must(s.e.save("committed"))
	s.write(filepath.Join(s.e.Paths.Root, "last-update.json"), string(stale))
	if _, err := s.recover(false); err != nil {
		t.Fatal(err)
	}
	if got := s.public(); got["phase"] != "committed" {
		t.Fatalf("published phase: %v", got["phase"])
	}
	// The result of a later operation is not replaced by an older one.
	later := strings.ReplaceAll(string(stale), recoveryID, strings.Repeat("b", 32))
	s.write(filepath.Join(s.e.Paths.Root, "last-update.json"), later)
	if _, err := s.recover(false); err != nil {
		t.Fatal(err)
	}
	if got := s.public(); got["id"] != strings.Repeat("b", 32) {
		t.Fatal("an older operation replaced the last one")
	}
}

// The ban service may have lifted a ban since the snapshot was taken; an
// update must insist on equal tables, the way back must not.
func TestADifferentTableStopsTheUpdateButNotItsRollback(t *testing.T) {
	s := newStoppedUpdate(t)
	s.tables["seed.sock"] = errors.New("missing=1")
	if _, err := s.e.awaitTables(filepath.Join(s.e.Directory, "seed.sock")); err == nil {
		t.Fatal("the update went on with other tables")
	}
	if err := s.e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if got := strVal(s.e.State["phase"]); got != "rolled_back" {
		t.Fatalf("phase %s", got)
	}
	if len(strSlice(s.e.State["recovery_warnings"])) != 1 {
		t.Fatalf("warnings: %v", s.e.State["recovery_warnings"])
	}
	s.settled(s.original)
}
