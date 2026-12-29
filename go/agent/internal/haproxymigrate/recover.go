package haproxymigrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Recovery of an operation its own process could not finish: by the watchdog
// timer, by the unit that runs after a restart of the host, or by an operator.

const (
	// unattendedAttempts bounds the tries of one watchdog or one boot. An
	// operator can always try again.
	unattendedAttempts = 3
	// packageTimeout is far beyond what a package of a few megabytes takes.
	// Stopping apt-get leaves the dpkg it started at work, so it is for a hang.
	packageTimeout = 10 * time.Minute
	// dpkgLockWait is how long a rollback waits for a dpkg still at work.
	dpkgLockWait = 3 * time.Minute
	// bootHealthWait covers the containers that start with the host.
	bootHealthWait = 5 * time.Minute
)

var packageEnvironment = map[string]string{"NEEDRESTART_SUSPEND": "1", "NEEDRESTART_MODE": "l"}

// recoveryMode is what a recovery may assume; the zero value is a regular run.
type recoveryMode struct {
	active     bool // a recovery, not the first rollback
	rebooted   bool // the host restarted since the operation began
	tablesLost bool // the live tables cannot equal the snapshot any more
}

// armBoot leaves a unit that finishes this operation should the host restart:
// the watchdog and the temporary peer exist only until then.
func (e *Engine) armBoot(recoveryBinary string) error {
	if e.Paths.BootUnit == "" {
		return nil
	}
	command := filepath.Join(e.Directory, recoveryBinary)
	unit := fmt.Sprintf(`# Written by an HAProxy update; removed when it ends.
[Unit]
Description=Finish an interrupted HAProxy update
After=network-online.target haproxy.service docker.service %s
ConditionPathExists=%s

[Service]
Type=simple
ExecStart=%s haproxy-migrate recover --watchdog --id %s
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
`, strings.Join(pausedUnits, " "), command, command, filepath.Base(e.Directory))
	if err := atomicWrite(e.Paths.BootUnit, []byte(unit), 0o644, 0, 0); err != nil {
		return err
	}
	link := e.bootLink()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Symlink(e.Paths.BootUnit, link); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(link)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (e *Engine) bootLink() string {
	return filepath.Join(filepath.Dir(e.Paths.BootUnit), "multi-user.target.wants", filepath.Base(e.Paths.BootUnit))
}

// disarm removes both guards of a settled operation.
func (e *Engine) disarm(watchdog string) {
	e.Host.CancelWatchdog(watchdog)
	if e.Paths.BootUnit == "" {
		return
	}
	raw, err := os.ReadFile(e.Paths.BootUnit)
	if err != nil || !strings.Contains(string(raw), " --id "+strVal(e.State["id"])+"\n") {
		return
	}
	_ = os.Remove(e.bootLink())
	_ = os.Remove(e.Paths.BootUnit)
}

func (e *Engine) warn(text string) {
	warnings := strSlice(e.State["recovery_warnings"])
	for _, known := range warnings {
		if known == text {
			return
		}
	}
	e.State["recovery_warnings"] = append(warnings, text)
}

func (e *Engine) tablesUnverified(reason string) {
	e.warn("The ban and sign-in tables could not be compared with the state before the update: " + reason)
}

// seedServes says whether the temporary peer is there to hand the tables over.
func (e *Engine) seedServes() bool {
	if e.State["seed_ready"] != true {
		return false
	}
	seed, _ := e.units()
	if !e.recovery.rebooted && e.Host.Active(seed+".service") {
		return true
	}
	e.tablesUnverified("the temporary peer is gone")
	return false
}

// rollbackConfig puts the configuration back, with the temporary peer in it
// while that one still serves the tables, and says whether it is in there.
func (e *Engine) rollbackConfig(seeded bool) (bool, error) {
	path := e.Paths.Config
	kept, err := e.keepNewer(path, func(current []byte) ([]byte, error) {
		name, port := strVal(e.State["seed_name"]), intVal(e.State["seed_port"])
		peer := regexp.MustCompile(fmt.Sprintf(`(?m)^[ \t]+peer %s 127\.0\.0\.1:%d[ \t]*\r?\n`, regexp.QuoteMeta(name), port))
		return peer.ReplaceAll(current, nil), nil
	})
	if kept || err != nil {
		return false, err
	}
	if !seeded {
		return false, e.restore(path)
	}
	original, err := e.original(path)
	if err != nil {
		return false, err
	}
	candidate, err := AddSeed(string(original), layoutFromState(e.State["layout"]), strVal(e.State["seed_name"]), intVal(e.State["seed_port"]))
	if err != nil {
		return false, err
	}
	rec := e.fileRecord(path)
	return true, e.put(path, []byte(candidate), os.FileMode(intVal(rec["mode"])), intVal(rec["uid"]), intVal(rec["gid"]))
}

// keepNewer handles a file somebody changed after the operation had stopped,
// such as a site applied in the panel: only what this operation wrote is taken
// out of it. It says whether that was the case.
func (e *Engine) keepNewer(path string, clean func([]byte) ([]byte, error)) (bool, error) {
	if !e.recovery.active || isSymlink(path) {
		return false, nil
	}
	current, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil // an interrupted dpkg may lose it; there is the saved one
	}
	if err != nil {
		return false, err
	}
	rec, digest := e.fileRecord(path), bytesDigest(current)
	written, _ := e.State["written_files"].(map[string]any)
	kept, _ := e.State["kept_files"].(map[string]any)
	// A repeated try finds the file as the previous one left it.
	if digest != strVal(kept[path]) && (digest == strVal(rec["digest"]) || digest == strVal(written[path]) || strVal(written[path]) == "") {
		return false, nil
	}
	cleaned, err := clean(current)
	if err != nil {
		return false, err
	}
	if kept == nil {
		kept = map[string]any{}
		e.State["kept_files"] = kept
	}
	kept[path] = bytesDigest(cleaned)
	e.warn("Changes made after the update had stopped were kept: " + filepath.Base(path))
	return true, e.put(path, cleaned, os.FileMode(intVal(rec["mode"])), intVal(rec["uid"]), intVal(rec["gid"]))
}

func (e *Engine) configKept() bool {
	kept, _ := e.State["kept_files"].(map[string]any)
	return e.recovery.active && kept[e.Paths.Config] != nil
}

// rollbackVariables puts the settings back, or only the HAProxy branch in them.
func (e *Engine) rollbackVariables() error {
	kept, err := e.keepNewer(e.Paths.Variables, func(current []byte) ([]byte, error) {
		original, err := e.original(e.Paths.Variables)
		if err != nil {
			return nil, err
		}
		return copyVariables(current, original, "haproxy_package_provider", "haproxy_package_branch")
	})
	if kept || err != nil {
		return err
	}
	return e.restore(e.Paths.Variables)
}

// copyVariables gives the named settings in current the values, or the
// absence, they have in original.
func copyVariables(current, original []byte, names ...string) ([]byte, error) {
	var from, to yaml.Node
	for raw, doc := range map[*[]byte]*yaml.Node{&original: &from, &current: &to} {
		if err := yaml.Unmarshal(*raw, doc); err != nil {
			return nil, err
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			return nil, migErr("Installer variables must be a YAML mapping")
		}
	}
	source, target := from.Content[0], to.Content[0]
	for _, name := range names {
		var pair []*yaml.Node
		for i := 0; i+1 < len(source.Content); i += 2 {
			if source.Content[i].Value == name {
				pair = source.Content[i : i+2]
			}
		}
		at := len(target.Content)
		for i := 0; i+1 < len(target.Content); i += 2 {
			if target.Content[i].Value == name {
				at = i
				target.Content = slices.Delete(target.Content, i, i+2)
				break
			}
		}
		target.Content = slices.Insert(target.Content, at, pair...)
	}
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&to); err != nil {
		return nil, err
	}
	return out.Bytes(), encoder.Close()
}

// settlePackages finishes what an interrupted dpkg left and apt-get refuses to
// work with. Service starts are blocked by now. The results do not matter: the
// reinstall that follows is what has to succeed.
func (e *Engine) settlePackages() error {
	if err := e.dpkg("--force-confold", "--configure", "-a"); err != nil {
		return err
	}
	broken := func(pkg string) bool {
		switch e.packageStatus(pkg) {
		case "installed", "config-files", "not-installed":
			return false
		}
		return true
	}
	for _, pkg := range e.addedPackages() {
		if broken(pkg) {
			if err := e.dpkg("--force-remove-reinstreq", "--force-depends", "--remove", pkg); err != nil {
				return err
			}
		}
	}
	// apt-get cannot reinstall a package stopped on its way out.
	name := strVal(e.State["old_package"])
	if name == "" {
		name = "haproxy"
	}
	archives := []string{filepath.Join(e.Directory, "haproxy-old.deb")}
	damaged := broken(name)
	if tls, ok := pkgRecordOne(e.State["old_tls"]); ok {
		archives = append(archives, filepath.Join(e.Directory, "tls-old.deb"))
		damaged = damaged || broken(tls.Package)
	}
	if damaged {
		return e.dpkg(append([]string{"--force-confold", "--install"}, archives...)...)
	}
	return nil
}

// dpkg runs it once another package job has let go of its database.
func (e *Engine) dpkg(args ...string) error {
	deadline := nowFunc().Add(dpkgLockWait)
	for {
		res, err := e.Host.Command(append([]string{"/usr/bin/dpkg"}, args...),
			CmdOpts{Timeout: packageTimeout, EnvExtra: packageEnvironment})
		if err != nil {
			return err
		}
		if res.Code == 0 || !strings.Contains(res.Stderr, "locked by another process") || !nowFunc().Before(deadline) {
			return nil
		}
		sleepFunc(2 * time.Second)
	}
}

// settledHealth is the check after the services were started again. After a
// restart of the host the panel and Authelia may still be starting.
func (e *Engine) settledHealth() error {
	deadline := nowFunc().Add(bootHealthWait)
	for {
		err := e.Health()
		if err == nil || !e.recovery.rebooted || !nowFunc().Before(deadline) {
			return err
		}
		sleepFunc(5 * time.Second)
	}
}

func (e *Engine) stopPaused() error {
	for _, unit := range strSlice(e.State["resume_units"]) {
		if e.Host.Active(unit) {
			if err := e.Host.Service("stop", unit); err != nil {
				return err
			}
		}
	}
	return nil
}

// abort ends an operation that changed nothing but the paused services.
func (e *Engine) abort() error {
	if e.State["policy_blocked"] == true {
		if err := e.restore(e.Paths.Policy); err != nil {
			return err
		}
		e.State["policy_blocked"] = false
	}
	if err := e.resume(false); err != nil {
		return err
	}
	if err := e.resume(true); err != nil {
		return err
	}
	if err := e.save("aborted"); err != nil {
		return err
	}
	_, watchdog := e.units()
	e.disarm(watchdog)
	return nil
}

// release gives the gateway its services back while the operation waits for an
// operator: the old or the new HAProxy still serves, so bans, certificates and
// the panel must go on. Every step is tried whatever the others do.
func (e *Engine) release() {
	// Without the peer line, which must not get into what is applied meanwhile.
	_, _ = e.rollbackConfig(false)
	if e.State["policy_blocked"] == true && e.restore(e.Paths.Policy) == nil {
		e.State["policy_blocked"] = false
	}
	for _, unit := range strSlice(e.State["resume_units"]) {
		_ = e.Host.Service("start", unit)
	}
	// Reinstalling a broken package drops its hold.
	_ = e.restoreHolds(true)
	e.State["released"] = true
}

// Recover finishes or rolls back an interrupted migration or rollback. An
// unattended call (the watchdog's) gives up after a few tries; one by an
// operator never does.
func (e *Engine) Recover(identifier string, unattended bool) (map[string]any, error) {
	var summary map[string]any
	err := e.withLock(func() error {
		if err := e.load(identifier); err != nil {
			return err
		}
		if err := e.recover(unattended); err != nil {
			return err
		}
		summary = e.Summary()
		return nil
	})
	return summary, err
}

func (e *Engine) recover(unattended bool) error {
	seed, watchdog := e.units()
	switch strVal(e.State["phase"]) {
	case "preparing":
		return e.save("aborted")
	case "committed", "rolled_back", "aborted", "prepared":
		if err := e.resume(false); err != nil {
			return err
		}
		if err := e.resume(true); err != nil {
			return err
		}
		_, _ = e.Host.Command([]string{"/usr/bin/systemctl", "stop", seed + ".service"}, CmdOpts{Check: false})
		e.disarm(watchdog)
		return e.publish()
	}
	inUse := e.State["released"] == true
	for _, unit := range strSlice(e.State["resume_units"]) {
		inUse = inUse || e.Host.Active(unit)
	}
	if inUse && e.awaitingConfirmation() {
		return migErr("Confirm or roll back the configuration change in the panel first")
	}
	boot := bootIDFunc()
	started := strVal(e.State["boot_id"])
	e.recovery = recoveryMode{active: true, rebooted: started != "" && started != boot}
	e.recovery.tablesLost = e.recovery.rebooted
	if !unattended {
		if err := e.guardOperator(boot); err != nil {
			return err
		}
	} else {
		attempts := intVal(e.State["recovery_attempts"])
		if strVal(e.State["recovery_boot"]) != boot {
			attempts = 0
		}
		if attempts >= unattendedAttempts {
			e.release()
			e.State["operator_recovery_required"] = true
			return e.save("recovery_exhausted")
		}
		e.State["recovery_attempts"], e.State["recovery_boot"] = attempts+1, boot
		if err := e.save(""); err != nil {
			return err
		}
	}
	err := e.recoverOnce(inUse || e.recovery.rebooted)
	if err == nil {
		return nil
	}
	switch strVal(e.State["phase"]) {
	case "committed", "rolled_back", "aborted":
		return err
	}
	if !unattended {
		// The operator decides when to try again, or a restart of the host.
		e.release()
		e.Host.CancelWatchdog(watchdog)
	}
	e.State["rollback_failure"] = err.Error()
	_ = e.save("rollback_failed")
	return err
}

// guardOperator makes the watchdog and the unit for a restart finish what an
// operator began, should the connection or the power go away. The agent saved
// by an earlier release may lack a way to do that, so this one is used.
func (e *Engine) guardOperator(boot string) error {
	executable, err := engineBinaryFunc()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		return err
	}
	if _, saved := e.recoveryCommand(); saved != bytesDigest(data) {
		if err := atomicWrite(filepath.Join(e.Directory, "operator-agent"), data, 0o700, 0, 0); err != nil {
			return err
		}
		e.State["operator_engine_digest"] = bytesDigest(data)
	}
	e.State["recovery_attempts"], e.State["recovery_boot"] = 0, boot
	if err := e.save(""); err != nil {
		return err
	}
	binary, _ := e.recoveryCommand()
	if err := e.armBoot(binary); err != nil {
		return err
	}
	_, watchdog := e.units()
	if err := e.Host.Watchdog(e.Directory, watchdog, binary); err != nil &&
		!e.Host.Active(watchdog+".timer") && !e.Host.Active(watchdog+".service") {
		return err
	}
	return nil
}

// awaitingConfirmation says whether a configuration applied in the panel still
// waits for the user: stopping its service now would lose that change.
func (e *Engine) awaitingConfirmation() bool {
	path := strVal(e.State["control_journal"])
	if path == "" {
		path = e.Paths.ControlState
	}
	raw, err := os.ReadFile(path)
	var transaction struct{ State string }
	return err == nil && json.Unmarshal(raw, &transaction) == nil &&
		(transaction.State == "prepared" || transaction.State == "pending_confirmation") &&
		e.Host.Active("haproxy-controld.service")
}

func (e *Engine) recoverOnce(inUse bool) error {
	_, dumped := e.State["server_state"]
	downgrade := strVal(e.State["operation"]) == "rollback" && e.State["seed_ready"] != true
	if !dumped && !downgrade {
		return e.abort()
	}
	if err := e.stopPaused(); err != nil {
		return err
	}
	if dumped && inUse {
		// The gateway was in use since: what it has now counts, unless
		// HAProxy is down.
		_ = e.dumpServers()
	}
	if downgrade {
		return e.abortDowngrade()
	}
	// A later agent may finish it, as with a rollback of a committed
	// transaction: the saved packages are verified either way.
	if err := e.checkArtifacts(false); err != nil {
		return err
	}
	return e.rollbackLocked()
}

// publish repeats the public summary when a crash kept it from being written:
// every other maintenance operation reads that one.
func (e *Engine) publish() error {
	name := "last-migration.json"
	if e.Patch {
		name = "last-update.json"
	}
	raw, err := os.ReadFile(filepath.Join(e.Paths.Root, name))
	if err != nil || !strings.Contains(string(raw), strVal(e.State["id"])) {
		return nil
	}
	return e.save("")
}
