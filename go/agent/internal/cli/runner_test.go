package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
	"golang.org/x/sys/unix"
)

func resetRunnerHooks(t *testing.T) {
	t.Helper()
	origAgent := agentBinary
	origStaged := stagedAgent
	origSrc := sourceDirOverride
	origCfg := configDirOverride
	origHome := installHomeOverride
	origSubproc := runSubprocessFn
	origRunCmd := runCommandFn
	origOffer := offerPendingRebootFn
	origFetch := fetchRunnerFn
	origPlaybook := runPlaybookFn
	origReqRoot := requireRootFn
	origUpdateSrc := updateManagedSourceFn
	origReexec := reexecAfterSourceFn
	origSyncDeps := syncRuntimeDepsFn
	origChanges := changesScopeFn
	origRecord := recordAppliedSourceFn
	origBackup := backupConfigurationFn
	origLockPath := maintenanceLockPath
	origBroker := startedByUpdateBrokerFn
	origStageAgent := stageAgentForFn
	origRuntime := runtimeHAProxyConfigDir

	t.Cleanup(func() {
		ReleaseMaintenanceLock()
		agentBinary = origAgent
		stagedAgent = origStaged
		sourceDirOverride = origSrc
		configDirOverride = origCfg
		installHomeOverride = origHome
		runSubprocessFn = origSubproc
		runCommandFn = origRunCmd
		offerPendingRebootFn = origOffer
		fetchRunnerFn = origFetch
		runPlaybookFn = origPlaybook
		requireRootFn = origReqRoot
		updateManagedSourceFn = origUpdateSrc
		reexecAfterSourceFn = origReexec
		syncRuntimeDepsFn = origSyncDeps
		changesScopeFn = origChanges
		recordAppliedSourceFn = origRecord
		backupConfigurationFn = origBackup
		maintenanceLockPath = origLockPath
		startedByUpdateBrokerFn = origBroker
		stageAgentForFn = origStageAgent
		runtimeHAProxyConfigDir = origRuntime
	})
}

func TestRunPlaybookBootstrapAndFallback(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	agent := filepath.Join(root, "easy-ha-proxy-agent")
	fetched := filepath.Join(root, "staged-agent")
	_ = os.WriteFile(agent, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(fetched, []byte("#!/bin/sh\n"), 0o755)
	cfg := filepath.Join(root, "config")
	_ = os.MkdirAll(cfg, 0o700)
	for _, name := range ConfigurationFiles {
		_ = os.WriteFile(filepath.Join(cfg, name), []byte("{}\n"), 0o600)
	}
	src := filepath.Join(root, "source")
	_ = os.MkdirAll(filepath.Join(src, "ansible"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "ansible/easy-ha-proxy.yml"), []byte("[]\n"), 0o600)

	agentBinary = agent
	sourceDirOverride = src
	offerCount := 0
	offerPendingRebootFn = func(_ *Context, _ bool) (bool, error) {
		offerCount++
		return false, nil
	}
	fetchRunnerFn = func(_ ioWriter, _ string) (string, error) { return fetched, nil }

	supportedRC := 0
	partsOut := `{"parts":{"native":{}}}`
	runSubprocessFn = func(name string, args ...string) subprocessResult {
		if len(args) >= 2 && args[1] == "parts" {
			return subprocessResult{ExitCode: 0, Stdout: partsOut}
		}
		return subprocessResult{ExitCode: supportedRC}
	}

	var runs [][]string
	runCommandFn = func(_ ioWriter, cmd []string, _ []string) error {
		runs = append(runs, cmd)
		return nil
	}

	ctx := NewContext(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err := RunPlaybook(ctx, "ha-adm-native,ha-cfg,status", PlaybookOptions{Directory: cfg}); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0][1] != "apply" || runs[0][2] != "run" || runs[0][4] != "native" {
		t.Fatalf("expected bootstrap native then playbook, got %v", runs)
	}
	if !strings.Contains(strings.Join(runs[1], " "), "status_check_fail_on_error=true") {
		t.Fatalf("missing status_check_fail_on_error=true in %v", runs[1])
	}

	// Plan (check mode) does not run bootstrap native.
	runs = nil
	if err := RunPlaybook(ctx, "ha-adm-native,status", PlaybookOptions{Directory: cfg, CheckMode: true}); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || !containsString(runs[0], "--check") {
		t.Fatalf("expected single --check run, got %v", runs)
	}

	// Older agent without "apply playbook" falls back to fetched runner.
	runs = nil
	supportedRC = 2
	if err := RunPlaybook(ctx, "status", PlaybookOptions{Directory: cfg}); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0][0] != fetched {
		t.Fatalf("expected fetched runner, got %v", runs)
	}

	// Upgrade tag triggers OfferPendingReboot only on real apply.
	supportedRC = 0
	offerCount = 0
	_ = RunPlaybook(ctx, "upgrade,status", PlaybookOptions{Directory: cfg})
	if offerCount != 1 {
		t.Fatalf("expected offerPendingReboot once after upgrade, got %d", offerCount)
	}
	_ = RunPlaybook(ctx, "upgrade,status", PlaybookOptions{Directory: cfg, CheckMode: true})
	if offerCount != 1 {
		t.Fatalf("check mode must not offer reboot, got %d", offerCount)
	}

	// Missing config file fails before running anything.
	_ = os.Remove(filepath.Join(cfg, "secrets.yml"))
	if err := RunPlaybook(ctx, "status", PlaybookOptions{Directory: cfg}); err == nil || !strings.Contains(err.Error(), "Configuration is incomplete") {
		t.Fatalf("expected incomplete config error, got %v", err)
	}
}

// fakeProc points procRoot at a directory holding one process with the given
// command line and memory map; @HOME@ stands for home.
func fakeProc(t *testing.T, home, cmdline, maps string) {
	t.Helper()
	proc := t.TempDir()
	orig := procRoot
	procRoot = proc
	t.Cleanup(func() { procRoot = orig })
	_ = os.MkdirAll(filepath.Join(proc, "42"), 0o755)
	_ = os.MkdirAll(filepath.Join(proc, "self"), 0o755)
	_ = os.WriteFile(filepath.Join(proc, "42/cmdline"), []byte(strings.ReplaceAll(cmdline, "@HOME@", home)), 0o600)
	_ = os.WriteFile(filepath.Join(proc, "42/maps"), []byte(strings.ReplaceAll(maps, "@HOME@", home)), 0o600)
}

func TestSyncRuntimeDependenciesRemovesTheUnusedVenv(t *testing.T) {
	resetRunnerHooks(t)
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "venv/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(home, "venv/bin/python"), []byte("#!/bin/sh\n"), 0o755)
	_ = os.MkdirAll(filepath.Join(home, "tmp/ansible/leftover"), 0o755)
	installHomeOverride = home
	fakeProc(t, home, "/usr/bin/sleep\x0060\x00", "7f00-7f01 r-xp 0 08:01 1 /usr/lib/libc.so.6\n")
	runCommandFn = func(_ ioWriter, cmd []string, _ []string) error {
		t.Fatalf("no command expected, got %v", cmd)
		return nil
	}
	var out bytes.Buffer
	if err := SyncRuntimeDependencies(&out); err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(home, "venv")) || fileExists(filepath.Join(home, "tmp/ansible")) {
		t.Fatalf("venv and tmp/ansible should be gone: %s", out.String())
	}
}

func TestSyncRuntimeDependenciesKeepsAVenvInUse(t *testing.T) {
	for name, proc := range map[string][2]string{
		// The pre-1.2.0 broker runs as venv/bin/python ...
		"argument": {"@HOME@/venv/bin/python\x00-m\x00broker\x00", ""},
		// ... and the venv python is a symlink, so the command line may name
		// the system interpreter while the venv's modules are mapped.
		"mapping": {"/usr/bin/python3\x00broker\x00", "7f00-7f01 r--p 0 08:01 1 @HOME@/venv/lib/python3.12/site-packages/yaml/_yaml.so\n"},
	} {
		t.Run(name, func(t *testing.T) {
			resetRunnerHooks(t)
			home := t.TempDir()
			installHomeOverride = home
			_ = os.MkdirAll(filepath.Join(home, "venv/bin"), 0o755)
			fakeProc(t, home, proc[0], proc[1])
			var out bytes.Buffer
			if err := SyncRuntimeDependencies(&out); err != nil {
				t.Fatal(err)
			}
			if !fileExists(filepath.Join(home, "venv")) || !strings.Contains(out.String(), "still in use") {
				t.Fatalf("a venv in use was touched: %s", out.String())
			}
		})
	}
}

func TestUpdateScopeAndChangesComponent(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	cfg := filepath.Join(root, "config")
	_ = os.MkdirAll(cfg, 0o700)
	_ = WriteText(filepath.Join(cfg, "vars.yml"), "haproxy_admin_image: repo:latest\n", 0o600)
	_ = WriteText(filepath.Join(cfg, "metadata.yml"), "source_channel: github\nconfiguration_pending: false\n", 0o600)
	_ = WriteText(filepath.Join(cfg, "secrets.yml"), "haproxy_admin_proxy_secret: x\n", 0o600)

	configDirOverride = cfg
	requireRootFn = func() error { return nil }
	maintenanceLockPath = filepath.Join(root, "op.lock")
	startedByUpdateBrokerFn = func() bool { return false }
	syncDepsCalled := 0
	syncRuntimeDepsFn = func(_ ioWriter) error { syncDepsCalled++; return nil }
	recordCalled := 0
	recordAppliedSourceFn = func(_ ioWriter, _ string) { recordCalled++ }
	var appliedTags string
	var appliedExtra map[string]any
	runPlaybookFn = func(_ *Context, tags string, opts PlaybookOptions) error {
		if appliedTags != "" {
			tags = appliedTags + "," + tags
		}
		appliedTags = tags
		appliedExtra = opts.ExtraVars
		return nil
	}

	// Narrow changes scope runs only needed tags without syncRuntimeDeps.
	t.Setenv(UpdateSourceRefreshedEnv, "1")
	changesScopeFn = func(_ ioWriter, _ string) map[string]any {
		return map[string]any{"full": false, "ready": true, "tags": []string{"ha-adm-guardd", "status"}, "changed": 2}
	}
	ctx := NewContext(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err := CommandUpdate(ctx, UpdateArgs{Component: "changes", SourceChannel: "github"}); err != nil {
		t.Fatal(err)
	}
	if appliedTags != "ha-adm-guardd,status" || recordCalled != 1 || syncDepsCalled != 0 {
		t.Fatalf("unexpected narrow update: tags=%s record=%d deps=%d", appliedTags, recordCalled, syncDepsCalled)
	}

	// Full fallback refused when NoFullFallback is set.
	appliedTags = ""
	ReleaseMaintenanceLock()
	t.Setenv(UpdateSourceRefreshedEnv, "1")
	changesScopeFn = func(_ ioWriter, _ string) map[string]any {
		return map[string]any{"full": true, "ready": false, "tags": []string{}, "changed": 1}
	}
	if err := CommandUpdate(ctx, UpdateArgs{Component: "changes", SourceChannel: "github", NoFullFallback: true}); err == nil {
		t.Fatal("expected error when full fallback is forbidden")
	}

	// A targeted update that covered everything the version changes is recorded.
	for _, c := range []struct {
		needs  string
		record int
	}{{"ha-adm-native", 1}, {"docker", 0}} {
		ReleaseMaintenanceLock()
		appliedTags, recordCalled = "", 0
		t.Setenv(UpdateSourceRefreshedEnv, "1")
		changesScopeFn = func(_ ioWriter, _ string) map[string]any {
			return map[string]any{"full": false, "ready": true, "tags": []string{c.needs, "status"}}
		}
		if err := CommandUpdate(ctx, UpdateArgs{Component: "services", SourceChannel: "github"}); err != nil {
			t.Fatal(err)
		}
		if recordCalled != c.record {
			t.Fatalf("services when the version needs %s: recorded %d times", c.needs, recordCalled)
		}
	}
	appliedTags = ""

	// Automatic OS passes easy_ha_proxy_automatic_os_upgrade=true and rejects non-os.
	ReleaseMaintenanceLock()
	if err := CommandUpdate(ctx, UpdateArgs{Component: "all", AutomaticOS: true}); err == nil {
		t.Fatal("expected error for --automatic-os with non-os component")
	}
	ReleaseMaintenanceLock()
	if err := CommandUpdate(ctx, UpdateArgs{Component: "os", NoFetch: true, AutomaticOS: true}); err != nil {
		t.Fatal(err)
	}
	if appliedTags != "upgrade,status" || appliedExtra["easy_ha_proxy_automatic_os_upgrade"] != true {
		t.Fatalf("expected automatic os extra var, got tags=%s extra=%v", appliedTags, appliedExtra)
	}
}

func TestFullBackupSelectionAndRestoreCommand(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	agent := filepath.Join(root, "agent")
	staged := filepath.Join(root, "staged")
	_ = os.WriteFile(agent, []byte(""), 0o755)
	_ = os.WriteFile(staged, []byte(""), 0o755)

	agentBinary = agent
	fetchCalls := 0
	fetchRunnerFn = func(_ ioWriter, _ string) (string, error) {
		fetchCalls++
		return staged, nil
	}

	runSubprocessFn = func(name string, args ...string) subprocessResult {
		return subprocessResult{ExitCode: 2, Stderr: "usage: easy-ha-proxy-agent full-backup backup ...\n"}
	}
	cmd, err := FullBackupCommand(&bytes.Buffer{})
	if err != nil || cmd[0] != agent || fetchCalls != 0 {
		t.Fatalf("expected installed agent, got %v (fetch=%d, err=%v)", cmd, fetchCalls, err)
	}

	runSubprocessFn = func(name string, args ...string) subprocessResult {
		return subprocessResult{ExitCode: 2, Stderr: "usage: easy-ha-proxy-agent <healthd|apply|version> [flags]\n"}
	}
	cmd, err = FullBackupCommand(&bytes.Buffer{})
	if err != nil || cmd[0] != staged || fetchCalls != 1 {
		t.Fatalf("expected fetched staged agent, got %v (fetch=%d, err=%v)", cmd, fetchCalls, err)
	}

	// An empty server has no agent, and its channel is still in the archive.
	agentBinary = filepath.Join(root, "absent")
	own := ownProgram
	t.Cleanup(func() { ownProgram = own })
	ownProgram = func() (string, error) { return "/staged/running-agent", nil }
	cmd, err = FullBackupCommand(&bytes.Buffer{})
	if err != nil || cmd[0] != "/staged/running-agent" || fetchCalls != 1 {
		t.Fatalf("empty server: got %v (fetch=%d, err=%v)", cmd, fetchCalls, err)
	}
	agentBinary = agent

	// restore-full forwards exact flags.
	requireRootFn = func() error { return nil }
	maintenanceLockPath = filepath.Join(root, "op.lock")
	startedByUpdateBrokerFn = func() bool { return false }
	var ranCmd []string
	runCommandFn = func(_ ioWriter, c []string, _ []string) error {
		ranCmd = c
		return nil
	}
	var out, errOut bytes.Buffer
	rc := RunCLI([]string{"restore-full", "/root/backup.enc", "--mode", "auto", "--skip-ssh", "--apply"}, strings.NewReader(""), &out, &errOut)
	if rc != 0 {
		t.Fatalf("restore-full failed: rc=%d err=%s", rc, errOut.String())
	}
	want := strings.Join([]string{staged, "full-backup", "restore", "/root/backup.enc", "--mode", "auto", "--replace-managed", "--skip-ssh", "--apply"}, " ")
	if strings.Join(ranCmd, " ") != want {
		t.Fatalf("got %q, want %q", strings.Join(ranCmd, " "), want)
	}
}

func TestCommandLanguageAndCLIHelp(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	cfg := filepath.Join(root, "config")
	_ = os.MkdirAll(cfg, 0o700)
	_ = WriteText(filepath.Join(cfg, "vars.yml"), "root_domain: example.test\n", 0o600)
	_ = WriteText(filepath.Join(cfg, "authelia.yml"), "authelia_notification_language: en\n", 0o600)
	_ = WriteText(filepath.Join(cfg, "metadata.yml"), "installer_language: en\n", 0o600)

	configDirOverride = cfg
	requireRootFn = func() error { return nil }
	maintenanceLockPath = filepath.Join(root, "op.lock")
	startedByUpdateBrokerFn = func() bool { return false }
	backupConfigurationFn = func(_ ioWriter, _ string) (string, error) { return "", nil }
	var playedTags string
	runPlaybookFn = func(_ *Context, tags string, _ PlaybookOptions) error {
		playedTags = tags
		return nil
	}

	var out, errOut bytes.Buffer
	if rc := RunCLI([]string{"language", "--language", "ru", "--apply"}, strings.NewReader(""), &out, &errOut); rc != 0 {
		t.Fatalf("language failed: %d %s", rc, errOut.String())
	}
	vars, _ := LoadYAMLMapping(filepath.Join(cfg, "vars.yml"))
	aut, _ := LoadYAMLMapping(filepath.Join(cfg, "authelia.yml"))
	meta, _ := LoadYAMLMapping(filepath.Join(cfg, "metadata.yml"))
	if vars.Value("haproxy_admin_default_language") != "ru" ||
		aut.Value("authelia_notification_language") != "ru" ||
		!strings.Contains(strVal(aut.Value("mail_subject")), "Уведомление безопасности") ||
		meta.Value("installer_language") != "ru" ||
		playedTags != LanguageTags {
		t.Fatalf("unexpected language update: vars=%v aut=%v meta=%v tags=%s", mapToGoMap(vars), mapToGoMap(aut), mapToGoMap(meta), playedTags)
	}

	// Helper capability probes.
	for _, argv := range [][]string{{"--probe"}, {"--help"}, {"update", "--help"}, {"language", "--help"}} {
		out.Reset()
		errOut.Reset()
		if rc := RunCLI(argv, strings.NewReader(""), &out, &errOut); rc != 0 {
			t.Fatalf("%v exited %d: %s", argv, rc, errOut.String())
		}
	}
	out.Reset()
	_ = RunCLI([]string{"update", "--help"}, strings.NewReader(""), &out, &errOut)
	for _, token := range []string{"--component", "daemons", "services"} {
		if !strings.Contains(out.String(), token) {
			t.Fatalf("update --help missing %q: %s", token, out.String())
		}
	}
}

// The closing check judges a host where the update is in place and recorded,
// so a check that fails does not make the next update replace the panel's
// files with older ones.
func TestAFailedStatusCheckLeavesTheUpdateRecorded(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	configDirOverride = filepath.Join(root, "config")
	runtimeHAProxyConfigDir = filepath.Join(root, "runtime")
	for path, text := range map[string]string{
		filepath.Join(configDirOverride, "vars.yml"):           "haproxy_admin_image: repo:latest\n",
		filepath.Join(configDirOverride, "metadata.yml"):       "source_channel: local\nconfiguration_pending: true\n",
		filepath.Join(configDirOverride, "secrets.yml"):        "haproxy_admin_proxy_secret: x\n",
		filepath.Join(runtimeHAProxyConfigDir, "websites.yml"): "sites: [] # edited in the panel\n",
	} {
		if err := WriteText(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(MaintenanceLockHeldEnv, "test")
	t.Setenv(ProgressEnv, "1")
	requireRootFn = func() error { return nil }
	syncRuntimeDepsFn = func(ioWriter) error { return nil }
	var events []string
	recordAppliedSourceFn = func(ioWriter, string) { events = append(events, "record") }
	failing := "ha-cfg"
	runPlaybookFn = func(_ *Context, tags string, _ PlaybookOptions) error {
		events = append(events, map[bool]string{true: "status", false: "stages"}[tags == "status"]+" progress="+os.Getenv(ProgressEnv))
		if tags == failing || strings.Contains(tags, failing) {
			return errors.New("failed")
		}
		return nil
	}
	update := func() error {
		events = nil
		return CommandUpdate(NewContext(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}), UpdateArgs{Component: "all", NoFetch: true})
	}
	if err := update(); err == nil || !ManagedConfigurationIsPending("") || strings.Join(events, ",") != "stages progress=1" {
		t.Fatalf("a stage failed: %v, %v", err, events)
	}
	failing = "status"
	if err := update(); err == nil || ManagedConfigurationIsPending("") ||
		strings.Join(events, ",") != "stages progress=1,record,status progress=" || os.Getenv(ProgressEnv) != "1" {
		t.Fatalf("the check failed: %v, %v", err, events)
	}
	kept, _ := filepath.Glob(filepath.Join(configDirOverride, "backups", "*", "runtime-haproxy-admin", "websites.yml"))
	if len(kept) == 0 {
		t.Fatal("the panel's files were replaced without a copy")
	}
}

// The source moves only when the agent built for it is here.
func TestTheSourceStaysWhenItsAgentIsNotAvailable(t *testing.T) {
	resetRunnerHooks(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	root := t.TempDir()
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	upstream, home := filepath.Join(root, "upstream"), filepath.Join(root, "home")
	source := filepath.Join(home, "source")
	fetcher := func(body string) string {
		// A configured bundle may be built from another commit: running is enough.
		return "easy_ha_proxy_agent_matches_source() { false; }\neasy_ha_proxy_agent_runs_cli() { [ -s \"$1\" ]; }\neasy_ha_proxy_fetch_agent() { " + body + "; }\n"
	}
	commit := func(body string) string {
		for name, text := range map[string]string{"installer/agent-fetch.sh": fetcher(body), "installer/easy-ha-proxy": "#!/bin/sh\n",
			"ansible/easy-ha-proxy.yml": "[]\n"} {
			if err := WriteText(filepath.Join(upstream, name), text, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		git(upstream, "add", ".")
		git(upstream, "commit", "-qm", "x")
		return git(upstream, "rev-parse", "HEAD")
	}
	if err := os.MkdirAll(upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	git(upstream, "init", "-qb", "main")
	first := commit("false")
	git(root, "clone", "-q", upstream, source)
	second := commit("echo 'not published yet' >&2; return 1")

	installHomeOverride, sourceDirOverride, configDirOverride = home, source, filepath.Join(root, "etc")
	agentBinary, stagedAgent = filepath.Join(root, "missing"), filepath.Join(root, "staged")
	moved, err := UpdateManagedSource(&bytes.Buffer{}, second)
	if err == nil || moved || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("moved=%v err=%v", moved, err)
	}
	if head := git(source, "rev-parse", "HEAD"); head != first {
		t.Fatalf("the source moved to %s without its agent", head)
	}

	third := commit("sed -n 's/^revision=//p' \"$1/.easy-ha-proxy-source-revision\" >\"$2\"")
	if moved, err = UpdateManagedSource(&bytes.Buffer{}, third); err != nil || !moved {
		t.Fatalf("moved=%v err=%v", moved, err)
	}
	if head := git(source, "rev-parse", "HEAD"); head != third {
		t.Fatalf("the source is at %s", head)
	}
	if raw, _ := os.ReadFile(stagedAgent); strings.TrimSpace(string(raw)) != third {
		t.Fatalf("staged agent: %q", raw)
	}

	// An installed agent of that revision needs no download.
	if err := WriteText(agentBinary, "#!/bin/sh\necho "+first+"\n", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := defaultStageAgentFor(&bytes.Buffer{}, first, []byte("exit 1\n")); err != nil {
		t.Fatal(err)
	}
}

// The lock lasts as long as the command that changes the host, the terminal
// may go away, and a request to stop reaches that command.
func TestApplyingOutlivesTheTerminalAndHoldsTheLock(t *testing.T) {
	resetLockHooks(t)
	root := t.TempDir()
	lock := filepath.Join(root, "op.lock")
	startedByUpdateBrokerFn = func() bool { return false }
	t.Setenv(MaintenanceLockHeldEnv, "")
	if err := HoldMaintenanceLock(lock); err != nil {
		t.Fatal(err)
	}
	started, asked := filepath.Join(root, "started"), filepath.Join(root, "asked")
	program := filepath.Join(root, "agent")
	if err := WriteText(program, `#!/bin/sh
trap 'echo stop >>"`+asked+`"; exit 7' TERM
[ -e /proc/self/fd/$EASY_HA_PROXY_MAINTENANCE_LOCK_FD ] || exit 9
echo >"`+started+`"
while :; do sleep 0.05; done
`, 0o755); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- defaultRunCommand(&bytes.Buffer{}, []string{program, "apply", "playbook"}, nil) }()
	for deadline := time.Now().Add(10 * time.Second); !fileExists(started); time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-finished:
			t.Fatalf("ended early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the command did not start")
		}
	}
	// As if this process had been killed: the command still has the lock.
	_ = unix.Close(maintenanceLockFD)
	maintenanceLockFD = -1
	assertFlockBusy(t, lock)
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGPIPE, syscall.SIGINT} {
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-finished:
		t.Fatalf("a hangup or the first Ctrl-C ended it: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if fileExists(asked) {
		t.Fatal("the first Ctrl-C already stopped it")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		var exit *CommandExitError
		if !errors.As(err, &exit) || exit.ExitCode != 7 || !fileExists(asked) {
			t.Fatalf("%v, asked %v", err, fileExists(asked))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request to stop did not reach the command")
	}
	fd, err := unix.Open(lock, unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("the lock outlived the command: %v", err)
	}
}

// The backup helper starts the stopped services again when it is asked to stop:
// the installer passes the request on and stays until that is done.
func TestTheInstallerWaitsForAStoppedBackup(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		root := t.TempDir()
		ready, asked, done := filepath.Join(root, "ready"), filepath.Join(root, "asked"), filepath.Join(root, "done")
		agent := filepath.Join(root, "agent")
		script := "#!/bin/sh\ntrap 'touch " + asked + "; sleep 1; touch " + done + "; exit 130' TERM\ntouch " + ready + "\nwhile :; do sleep 0.05; done\n"
		if err := os.WriteFile(agent, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		finished := make(chan error, 1)
		go func() { finished <- defaultRunCommand(&bytes.Buffer{}, []string{agent, "full-backup", "backup"}, nil) }()
		for began := time.Now(); !fileExists(ready); time.Sleep(10 * time.Millisecond) {
			if time.Since(began) > 10*time.Second {
				t.Fatal("the helper did not start")
			}
		}
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		if sig == syscall.SIGINT {
			// A terminal's Ctrl+C reaches the helper without the installer.
			time.Sleep(300 * time.Millisecond)
			if fileExists(asked) {
				t.Fatal("Ctrl+C reached the helper twice")
			}
			if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case err := <-finished:
			var exit *CommandExitError
			if !errors.As(err, &exit) || exit.ExitCode != 130 || !fileExists(done) {
				t.Fatalf("%v, done %v", err, fileExists(done))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the request to stop did not reach the helper")
		}
	}
}

func TestTheRestartedInstallerKeepsItsLock(t *testing.T) {
	resetLockHooks(t)
	root := t.TempDir()
	lock := filepath.Join(root, "op.lock")
	fd, err := unix.Open(lock, unix.O_RDWR|unix.O_CREAT, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(MaintenanceLockHeldEnv, "cli")
	t.Setenv(pyx.OperationLockFDEnv, strconv.Itoa(fd))
	if err := HoldMaintenanceLock(filepath.Join(root, "another")); err != nil || maintenanceLockFD != -1 {
		t.Fatalf("took over a descriptor of another file: %v", err)
	}
	t.Setenv(pyx.OperationLockFDEnv, strconv.Itoa(fd))
	if err := HoldMaintenanceLock(lock); err != nil || maintenanceLockFD != fd || os.Getenv(pyx.OperationLockFDEnv) != "" {
		t.Fatalf("fd %d, want %d: %v", maintenanceLockFD, fd, err)
	}
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("every program started from here would hold the lock")
	}
}

// A source tree uploaded from a Windows drive by an older release has mode
// 0777. The next command that applies something closes it, and only it.
func TestApplyingClosesTheManagedSourceToOtherUsers(t *testing.T) {
	resetRunnerHooks(t)
	root := t.TempDir()
	installHomeOverride, configDirOverride = root, filepath.Join(root, "etc")
	agentBinary = filepath.Join(root, "agent")
	outside := filepath.Join(root, "outside")
	source, other := filepath.Join(root, "source"), filepath.Join(root, "checkout")
	for path, text := range map[string]string{
		filepath.Join(source, "installer", "agent-fetch.sh"): "x", filepath.Join(source, "install.sh"): "x",
		filepath.Join(other, "installer", "agent-fetch.sh"): "x", outside: "x", agentBinary: "#!/bin/sh\n",
		filepath.Join(source, "ansible", "easy-ha-proxy.yml"): "[]\n", filepath.Join(other, "ansible", "easy-ha-proxy.yml"): "[]\n",
	} {
		if err := WriteText(path, text, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A link in place of an entrypoint must not make chmod reach outside.
	secret := filepath.Join(root, "secret")
	if err := WriteText(secret, "x", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(source, "install-local.sh")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vars.yml", "authelia.yml", "websites.yml", "tcp.yml", "secrets.yml", "metadata.yml", "inventory.ini",
		"authelia_users_initial.yml"} {
		if err := WriteText(filepath.Join(configDirOverride, name), "{}\n", 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(source, "link")); err != nil {
		t.Fatal(err)
	}
	mode := func(path string) os.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	open := []string{outside, source, filepath.Join(source, "installer"), filepath.Join(source, "installer", "agent-fetch.sh"),
		filepath.Join(source, "install.sh"), other, filepath.Join(other, "installer"), filepath.Join(other, "installer", "agent-fetch.sh")}
	for _, path := range open {
		if err := os.Chmod(path, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	runCommandFn = func(ioWriter, []string, []string) error { return nil }
	var out bytes.Buffer
	play := func(check bool) {
		t.Helper()
		out.Reset()
		if err := defaultRunPlaybook(NewContext(strings.NewReader(""), &out, &out), "status", PlaybookOptions{CheckMode: check}); err != nil {
			t.Fatal(err)
		}
	}
	sourceDirOverride = other
	play(false)
	sourceDirOverride = resolvePath(source)
	play(true)
	for _, path := range open {
		if mode(path) != 0o777 {
			t.Fatalf("%s changed to %o", path, mode(path))
		}
	}
	play(false)
	for i, path := range open {
		want := os.FileMode(0o777)
		if i >= 1 && i <= 4 {
			want = 0o755
		}
		if mode(path) != want {
			t.Errorf("%s: %o, want %o", path, mode(path), want)
		}
	}
	if mode(secret) != 0o600 {
		t.Errorf("a file outside the tree became %o", mode(secret))
	}
	if !strings.Contains(out.String(), "could change 4 files and directories") || strings.Contains(out.String(), "WARNING") {
		t.Errorf("nothing was said: %s", out.String())
	}
	if play(false); strings.Contains(out.String(), "Other users") {
		t.Errorf("a closed tree is reported again: %s", out.String())
	}
	if os.Geteuid() != 0 {
		return
	}
	// What another user left there stays his to change: that is said.
	if err := os.Chown(filepath.Join(source, "installer", "agent-fetch.sh"), 4242, 4242); err != nil {
		t.Fatal(err)
	}
	if play(false); !strings.Contains(out.String(), "agent-fetch.sh belongs to another user") {
		t.Errorf("a foreign file is not reported: %s", out.String())
	}
}
