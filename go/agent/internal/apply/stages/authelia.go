package stages

import (
	"bytes"
	"context"
	"crypto/sha1"
	"easy-ha-proxy/panel/shared/pyyaml"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/authelia"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/haproxy"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/tools"
)

// The Authelia stage: roles/authelia's install entry (install.yml with the
// fs, config, start, configd, bansd and usersd files it imports and the
// helpers they include), and the config and daemons entries run on request.
// The installer installs and updates only: users and every other setting are
// the web panel's.
func init() {
	register(Stage{Name: "authelia", Parts: []Part{
		{Name: "authelia/install", Role: "authelia", File: "install", Build: autheliaInstall},
		{Name: "authelia/reconcile", Role: "authelia", File: "reconcile", Build: autheliaReconcile},
		{Name: "authelia/config", Role: "authelia", File: "config", Build: autheliaConfigEntry},
		{Name: "authelia/daemons", Role: "authelia", File: "daemons", Build: autheliaDaemonsEntry},
		{Name: "authelia/update", Role: "authelia", File: "update", Build: autheliaUpdate},
	}})
}

const autheliaReconcileKey = "deferred Authelia reconciliation"

type deferredAuthelia struct {
	live, changed bool
}

// ScheduleAutheliaReconcile is used when the same play prepares Authelia,
// applies HAProxy, and can then reconcile the running containers.
func ScheduleAutheliaReconcile(ctx Context) {
	ctx.Shared[autheliaReconcileKey] = &deferredAuthelia{}
}

// AutheliaReconcileNeedsProxy checks whether the proxy must be applied
// before any Authelia reconciliation, including image-only changes later.
func AutheliaReconcileNeedsProxy(ctx Context) bool {
	state, _ := ctx.Shared[autheliaReconcileKey].(*deferredAuthelia)
	return state != nil && state.live
}

func autheliaReconcile(b *Builder) []engine.Step {
	state, _ := b.Shared[autheliaReconcileKey].(*deferredAuthelia)
	return whenEnabled(b, autheliaStart(b, func(*engine.Run) bool {
		return state != nil && state.live && state.changed
	}))
}

// HAProxy reads this marker inside its chroot. Its expiry releases new
// requests even if the updater is killed before removing the file.
func (b *Builder) holdAuthelia() engine.Step {
	wait, _ := strconv.Atoi(b.S("{{ authelia_start_wait_timeout | int }}"))
	return fact("Hold new Authelia requests during container replacement", func(r *engine.Run) bool {
		return r.Mode == engine.Apply
	}, func() error {
		config, err := os.ReadFile(b.Sys.Path("/etc/haproxy/haproxy.cfg"))
		if os.IsNotExist(err) || (err == nil && !bytes.Contains(config, []byte("http-request lua.wait-for-authelia "))) {
			return nil
		}
		if err != nil {
			return err
		}
		path := b.Sys.Path("/var/lib/haproxy/authelia-restarting")
		// In addition to the application's startup timeout, allow for
		// dependency health checks and the legacy mail spool migration.
		ttl := time.Duration(wait)*time.Second + 3*time.Minute
		prev, prevStop := b.autheliaHold, b.autheliaHoldStop
		b.autheliaHold, b.autheliaHoldStop = nil, nil
		if prevStop != nil {
			// Stop the previous refresh goroutine without unlinking the marker yet,
			// so WriteAtomic replaces it in place with no ENOENT window for HAProxy Lua.
			prevStop()
		} else if prev != nil {
			_ = prev()
			prev = nil
		}
		if err := writeAutheliaHoldMarker(path, ttl); err != nil {
			if prev != nil {
				_ = prev()
			}
			return err
		}
		stop := refreshAutheliaHold(path, ttl)
		b.autheliaHoldStop = stop
		b.autheliaHold = func() error {
			b.autheliaHoldStop = nil
			stop()
			err := os.Remove(path)
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		return nil
	})
}

func writeAutheliaHoldMarker(path string, ttl time.Duration) error {
	expires := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	return hostfile.WriteAtomic(path, []byte(expires+"\n"), 0644)
}

// refreshAutheliaHold keeps the marker alive while the updater works: a slow
// spool migration, database copy or compose retry can outlast any fixed TTL,
// and an expired marker releases traffic onto a still-starting Authelia. The
// refresh stops with the process, so a killed updater still lets the marker
// expire. The returned stop function ends the refresh; the caller removes the
// marker afterwards.
func refreshAutheliaHold(path string, ttl time.Duration) func() {
	interval := ttl / 3
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := writeAutheliaHoldMarker(path, ttl); err != nil {
					log.Printf("Could not extend the Authelia hold marker: %v", err)
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
		})
	}
}

// rescueNote is a block with a rescue that cleans up (cleanup may be nil)
// and then fails with its own message: the step's failure becomes that.
type rescueNote struct {
	engine.Resource
	cleanup func(sys *engine.System)
	msg     string
}

func (r *rescueNote) Apply(sys *engine.System, c engine.Change) error {
	if err := r.Resource.Apply(sys, c); err != nil {
		if r.cleanup != nil {
			r.cleanup(sys)
		}
		return fmt.Errorf("%s (%v)", r.msg, err)
	}
	return nil
}

// Changed passes an inner command's outcome through.
func (r *rescueNote) Changed() bool {
	if o, ok := r.Resource.(engine.Outcome); ok {
		return o.Changed()
	}
	return false
}

// poll is a command task with retries and until: (on apply only, as a
// command without check_mode: false); the last output and code are kept.
type poll struct {
	argv     []string
	tries    int
	delay    time.Duration
	until    func(out string, code int) bool
	fail     func(out string, code int) error // nil: failed_when: false
	out      string
	code     int
	ran      bool
	planRead bool // check_mode: false: it reads in plan mode too
}

func (p *poll) Describe() string { return "command " + strings.Join(p.argv, " ") }

func (p *poll) Check(sys *engine.System) (engine.Change, error) {
	if p.planRead {
		return engine.Change{Summary: "read"}, p.run(sys)
	}
	return engine.Change{Summary: "runs on apply", Run: true}, nil
}

func (p *poll) Apply(sys *engine.System, _ engine.Change) error {
	if p.planRead {
		return nil
	}
	return p.run(sys)
}

func (p *poll) run(sys *engine.System) error {
	p.ran = true
	for attempt := 0; attempt <= p.tries; attempt++ {
		if attempt > 0 {
			time.Sleep(p.delay)
		}
		out, code, err := sys.Exec(p.argv[0], p.argv[1:]...)
		if err != nil {
			out, code = "", -1
		}
		p.out, p.code = out, code
		if p.until == nil || p.until(out, code) {
			break
		}
	}
	if p.fail != nil {
		return p.fail(p.out, p.code)
	}
	return nil
}

func trimmed(s string) string { return strings.TrimSpace(s) }

func autheliaInstall(b *Builder) []engine.Step {
	enabled := b.Bool("{{ authelia_enabled | default(false) | bool }}")
	timesync := []string{"timedatectl", "show", "--property=NTPSynchronized", "--value"}
	initial := &poll{argv: timesync, planRead: true}
	unit := &poll{argv: []string{"systemctl", "show", "systemd-timesyncd.service", "--property=LoadState", "--value"}, planRead: true}
	final := &poll{argv: timesync, planRead: true}
	drifted := func(*engine.Run) bool { return trimmed(initial.out) != "yes" }
	retries, _ := strconv.Atoi(b.S("{{ authelia_test_time_sync_retries | int }}"))
	delay, _ := strconv.Atoi(b.S("{{ authelia_test_time_sync_delay | int }}"))
	syncFail := fmt.Sprintf("systemd-timesyncd could not synchronize the host clock within %d seconds. Check network access to "+
		"the configured NTP servers and run `timedatectl timesync-status`; then retry.", retries*delay)
	usersFile := b.S("{{ authelia_users_file }}")
	reader := b.S("{{ authelia_log_reader_user }}")
	lang := b.S("{{ authelia_notification_language }}")

	steps := []engine.Step{
		{Name: "Read host NTP synchronization state", Resource: initial},
		{Name: "Detect systemd-timesyncd", When: drifted, Resource: unit},
		assertStep("Require a time synchronization provider",
			func(r *engine.Run) bool { return !drifted(r) || (unit.code == 0 && trimmed(unit.out) == "loaded") },
			"The host clock is not synchronized and systemd-timesyncd is not available. Install it (for example `apt install "+
				"systemd-timesyncd`) or synchronize the clock with your own NTP provider, verify `timedatectl show --property=NTPSynchronized "+
				"--value` returns `yes`, and retry."),
		{Name: "Enable systemd-managed NTP", When: drifted,
			Resource: &rescueNote{Resource: &engine.Command{Argv: []string{"timedatectl", "set-ntp", "true"}}, msg: syncFail}},
		{Name: "Enable and restart systemd-timesyncd", When: drifted,
			Resource: &rescueNote{Resource: Unit("systemd-timesyncd.service", engine.Bool(true), "restarted"), msg: syncFail}},
		{Name: "Wait until the host clock is synchronized", When: drifted,
			Resource: &poll{argv: timesync, tries: retries, delay: time.Duration(delay) * time.Second,
				until: func(out string, _ int) bool { return trimmed(out) == "yes" },
				fail: func(out string, code int) error {
					if code != 0 || trimmed(out) != "yes" {
						return fmt.Errorf("%s", syncFail)
					}
					return nil
				}}},
		{Name: "Verify final host NTP synchronization state", Resource: final},
		assertStep("Stop before deploying Authelia with an inaccurate clock",
			func(*engine.Run) bool { return final.code == 0 && trimmed(final.out) == "yes" },
			"The host still does not report an NTP-synchronized clock. Authelia would refuse to start. Run `timedatectl status` and "+
				"`timedatectl timesync-status`, correct the time provider, and retry."),
		{Name: "Install Authelia host-side maintenance dependencies", Tags: restoreNet,
			Resource: &engine.AptInstall{Names: []string{"logrotate"}, UpdateCache: true, CacheValid: b.aptValid()}},
	}
	steps = append(steps, autheliaFS(b)...)
	redisOn := b.Bool("{{ authelia_session_redis_enabled | default(true) }}") && b.Bool("{{ authelia_redis_tune_overcommit | default(true) }}")
	selfservice := b.S("{{ authelia_users_mode }}") == "selfservice"
	steps = append(steps,
		engine.Step{Name: "Ensure vm.overcommit_memory=1 for Redis", When: func(*engine.Run) bool { return redisOn },
			Resource: &engine.Sysctl{Name: "vm.overcommit_memory", Value: b.S("{{ authelia_redis_overcommit_value | string }}"),
				File: b.S("{{ authelia_redis_sysctl_file }}"), Reload: true}},
		engine.Step{Name: "Seed Authelia users database once (selfservice mode)", When: func(*engine.Run) bool { return selfservice },
			Register: "authelia_users_t",
			Build:    b.Template("users_database.yml.j2", "{{ authelia_users_host_path }}", "authelia", "authelia", "0640", NoForce)},
		engine.Step{Name: b.S("Take back {{ authelia_log_reader_user }}'s read access to the Authelia users file"),
			When: func(*engine.Run) bool { return b.Exists(usersFile, false) }, Resource: &engine.ACL{Path: usersFile, User: reader, Absent: true}},
		engine.Step{Name: "Deploy logrotate config for Authelia", When: func(*engine.Run) bool { return b.Bool("{{ authelia_logrotate_enabled | default(true) | bool }}") },
			Build: b.Template("logrotate-authelia.j2", "/etc/logrotate.d/authelia", "root", "root", "0644")},
		assertStep("Validate Authelia notification language", func(*engine.Run) bool { return lang == "en" || lang == "ru" },
			"authelia_notification_language must be either 'en' or 'ru'."),
	)
	for _, tmpl := range []struct{ name, file string }{
		{"Event HTML", "Event.html"}, {"Event TXT", "Event.txt"},
		{"IdentityVerificationJWT HTML", "IdentityVerificationJWT.html"}, {"IdentityVerificationJWT TXT", "IdentityVerificationJWT.txt"},
		{"IdentityVerificationOTC HTML", "IdentityVerificationOTC.html"}, {"IdentityVerificationOTC TXT", "IdentityVerificationOTC.txt"},
	} {
		src := tmpl.file + "." + lang + ".j2"
		steps = append(steps, engine.Step{Name: "Deploy " + tmpl.name + " template (" + strings.ToUpper(lang) + ")",
			Build: b.Template(src, "/opt/authelia/email_templates/"+tmpl.file, "authelia", "authelia", "0640")})
	}
	steps = append(steps,
		engine.Step{Name: "Install bundled haproxy-lua-http http.lua",
			Build: b.CopyFile("lua/http.lua", "/etc/haproxy/lua/haproxy-lua-http/http.lua", "root", "root", "0644")},
		engine.Step{Name: "Install bundled json.lua", Build: b.CopyFile("lua/json.lua", "/etc/haproxy/lua/json.lua", "root", "root", "0644")},
		engine.Step{Name: "Install bundled auth-request.lua",
			Build: b.CopyFile("lua/auth-request.lua", "/etc/haproxy/lua/auth-request.lua", "root", "root", "0644")},
	)
	steps = append(steps, autheliaConfig(b, "install")...)
	steps = append(steps, autheliaConfigd(b)...)
	steps = append(steps, autheliaBansd(b)...)
	steps = append(steps, autheliaUsersd(b)...)
	for i := range steps {
		steps[i].When = andWhen(func(*engine.Run) bool { return enabled }, steps[i].When)
	}
	return steps
}

func autheliaFS(b *Builder) []engine.Step {
	readerGroup := "{{ authelia_log_reader_group }}"
	reader := b.S("{{ authelia_log_reader_user }}")
	root := b.S("{{ authelia_root_dir }}")
	redisDir := b.S("{{ authelia_redis_data_dir }}")
	logsDir := b.S("{{ authelia_logs_dir }}")
	logFile := b.S("{{ authelia_log_file }}")
	redis := b.Bool("{{ authelia_session_redis_enabled | default(true) }}")
	onRedis := func(*engine.Run) bool { return redis }
	logExisted := false
	steps := []engine.Step{
		{Name: "Ensure private runtime directory exists", Resource: b.Dir("/run/easy-ha-proxy", "root", readerGroup, "0750")},
		{Name: "Ensure groups for Authelia stack exist", Resource: &engine.Group{Name: "authelia", GID: b.S("{{ authelia_gid }}"), System: true}},
		{Name: "Ensure groups for Authelia stack exist", Resource: &engine.Group{Name: "authelia_redis", GID: b.S("{{ authelia_redis_gid }}"), System: true}},
		{Name: "Ensure users for Authelia stack exist", Resource: &engine.User{Name: "authelia", UID: b.S("{{ authelia_uid }}"), Group: "authelia",
			Shell: "/usr/sbin/nologin", System: true, NoHome: true}},
		{Name: "Ensure users for Authelia stack exist", Resource: &engine.User{Name: "authelia_redis", UID: b.S("{{ authelia_redis_uid }}"),
			Group: "authelia_redis", Shell: "/usr/sbin/nologin", System: true, NoHome: true}},
		{Name: "Ensure Authelia base dir exists and has correct permissions", Resource: b.Dir(root, "authelia", "authelia", "0750")},
		{Name: "Ensure the local Authelia notification file is private",
			Resource: &engine.Touch{Path: root + "/notification.log", Owner: "authelia", Group: "authelia", Mode: 0o600, Preserve: true}},
		{Name: "Ensure Authelia redis data dir exists", When: onRedis, Resource: b.Dir(redisDir, "authelia_redis", "authelia_redis", "0750")},
		{Name: "Ensure Authelia logs dir exists", Resource: b.Dir(logsDir, "authelia", readerGroup, "0750")},
		{Name: "Ensure directory for Authelia log exists",
			When:     func(*engine.Run) bool { logExisted = b.Exists(logFile, false); return !logExisted },
			Resource: b.Dir(filepath.Dir(logFile), "authelia", readerGroup, "0750")},
		{Name: "Create Authelia log file if it does not exist", When: func(*engine.Run) bool { return !logExisted },
			Resource: &engine.Touch{Path: logFile, Owner: "authelia", Group: b.S(readerGroup), Mode: 0o640}},
		{Name: "Ensure permissions on the existing Authelia log file", When: func(*engine.Run) bool { return logExisted },
			Resource: &engine.Attrs{Path: logFile, Owner: "authelia", Group: b.S(readerGroup), Mode: 0o640}},
		{Name: "Ensure ACL support is installed", Tags: restoreNet,
			Resource: &engine.AptInstall{Names: []string{"acl"}, UpdateCache: true, CacheValid: b.aptValid()}},
		{Name: "Allow haproxy reader user to read Authelia log (current file)", Resource: &engine.ACL{Path: logFile, User: reader, Perms: "r"}},
		{Name: "Ensure default ACL for Authelia logs dir", Resource: &engine.ACL{Path: logsDir, User: reader, Perms: "rx", Default: true}},
		{Name: "Remove inherited default ACL for log reader on Authelia root dir",
			Resource: &engine.ACL{Path: root, User: reader, Default: true, Absent: true}},
		{Name: "Remove inherited default ACL for log reader on Authelia redis dir", When: onRedis,
			Resource: &engine.ACL{Path: redisDir, User: reader, Default: true, Absent: true}},
	}
	db := root + "/" + filepath.Base(b.S("{{ authelia_storage_local_path | default('/config/db.sqlite3') }}"))
	for _, path := range []string{b.S("{{ authelia_config_file }}"), b.S("{{ authelia_env_file }}"), b.S("{{ authelia_docker_compose_file }}"),
		root + "/notification.log", db, db + "-wal", db + "-shm", db + "-journal", redisDir} {
		path := path
		steps = append(steps, engine.Step{Name: "Remove inherited log-reader ACL from private Authelia files and dirs",
			When: func(*engine.Run) bool {
				fi, err := os.Lstat(b.Sys.Path(path))
				return err == nil && fi.Mode()&os.ModeSymlink == 0
			},
			Resource: &engine.ACL{Path: path, User: reader, Absent: true}})
	}
	return append(steps,
		engine.Step{Name: "Allow haproxy reader user to traverse Authelia root dir (non-default ACL)", Resource: &engine.ACL{Path: root, User: reader, Perms: "x"}},
		engine.Step{Name: "Allow haproxy reader user to traverse Authelia logs dir (non-default ACL)", Resource: &engine.ACL{Path: logsDir, User: reader, Perms: "rx"}},
		engine.Step{Name: "Ensure Authelia email templates dir exists", Resource: b.Dir("/opt/authelia/email_templates", "authelia", "authelia", "0750")},
		engine.Step{Name: "Ensure HAProxy lua dir exists", Resource: b.Dir("/etc/haproxy/lua", "root", "root", "0755")},
		engine.Step{Name: "Ensure haproxy-lua-http dir exists", Resource: b.Dir("/etc/haproxy/lua/haproxy-lua-http", "root", "root", "0755")},
	)
}

func autheliaMailNotifyState(b *Builder) engine.Step {
	return engine.Step{Name: "Ensure the managed mail notification state exists",
		Build: b.Template("mail-notify.json.j2", "{{ easy_ha_proxy_config_dir | default('/etc/easy-ha-proxy') }}/mail-notify.json", "root", "root", "0600")}
}

// Installer rules have historically used this placeholder for domain names.
// Expand only that placeholder in the domain field, without evaluating Jinja.
func managedAutheliaRules(input any, rootDomain string) any {
	rules, ok := input.([]any)
	if !ok {
		return input
	}
	expanded := make([]any, len(rules))
	expandDomain := func(value any) any {
		if domain, ok := value.(string); ok {
			return strings.ReplaceAll(domain, "{{ root_domain }}", rootDomain)
		}
		return value
	}
	for i, value := range rules {
		rule, ok := value.(*pyyaml.Map)
		expanded[i] = value
		if !ok {
			continue
		}
		domain, ok := rule.Get("domain")
		if !ok {
			continue
		}
		copy := pyyaml.NewMap()
		rule.Each(copy.Set)
		if domains, ok := domain.([]any); ok {
			next := make([]any, len(domains))
			for j, item := range domains {
				next[j] = expandDomain(item)
			}
			copy.Set("domain", next)
		} else {
			copy.Set("domain", expandDomain(domain))
		}
		expanded[i] = copy
	}
	return expanded
}

// autheliaConfig transcribes config.yml for a role entry (install or
// config): the files, then restart.yml (config) or start.yml (install) when
// one of them changed or a restart is forced.
func autheliaConfig(b *Builder, entry string) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	managed := b.S("{{ authelia_users_mode }}") == "managed"
	selfservice := b.S("{{ authelia_users_mode }}") == "selfservice"
	force := b.Bool("{{ authelia_force_restart | default(false) }}")
	changed := false
	trustSrc := filepath.Join(b.RoleDir, "files", "mail_relay.d", "10-trust.sh")
	const path = "/opt/authelia/configuration.yml"
	template := b.Template("configuration.yml.j2", path, "authelia", "authelia", "0640")
	useRuntime := b.Bool("{{ authelia_use_runtime_settings | default(false) | bool }}")
	deferred, _ := b.Shared[autheliaReconcileKey].(*deferredAuthelia)
	steps := []engine.Step{
		autheliaMailNotifyState(b),
		{Name: "Deploy Authelia configuration", Register: "authelia_cfg_t",
			Build: func(r *engine.Run) (engine.Resource, error) {
				const rulesName = authelia.RulesVariable
				var managed any
				if b.Set.Has(rulesName) {
					rules, err := b.Set.Get(rulesName)
					if err != nil {
						return nil, err
					}
					managed = managedAutheliaRules(rules, b.S("{{ root_domain }}"))
					b.Set.SetFactRaw(rulesName, managed)
				}
				if useRuntime {
					// The installer copied these into the managed files at its
					// start (a plan never does); the panel may have saved newer
					// ones since. The next run copies them. Sites and extra
					// sign-in domains stay as copied at the start.
					authelia.RuntimeVariables(r.Sys.Path(path), managed).Each(func(name, value any) {
						b.Set.SetFactRaw(name.(string), value)
						if name == rulesName {
							managed = value
						}
					})
				}
				if err := authelia.ValidateAccessRuleValues(managed); err != nil {
					return nil, err
				}
				resource, err := template(r)
				if err != nil {
					return nil, err
				}
				resource.(*engine.File).Equivalent = authelia.EquivalentConfig
				return resource, nil
			}},
		{Name: "Deploy Authelia users database (managed mode)", When: func(*engine.Run) bool { return managed }, Register: "authelia_users_t",
			Build: b.Template("users_database.yml.j2", "{{ authelia_users_host_path }}", "authelia", "authelia", "0640")},
		{Name: "Seed Authelia users database once (selfservice mode)", When: func(*engine.Run) bool { return selfservice }, Register: "authelia_users_t",
			Build: b.Template("users_database.yml.j2", "{{ authelia_users_host_path }}", "authelia", "authelia", "0640", NoForce)},
		{Name: "Render .env file for Authelia docker stack", Register: "authelia_env_t",
			Build: b.Template("authelia.env.j2", "{{ authelia_env_file }}", "root", "root", "0600")},
		{Name: "Create the mail relay start-up scripts directory", Resource: b.Dir(root+"/mail_relay.d", "root", "root", "0755")},
		{Name: "Install the mail relay trust settings", Register: "authelia_mail_relay_trust",
			Build: b.CopyFile("mail_relay.d/10-trust.sh", root+"/mail_relay.d/10-trust.sh", "root", "root", "0644")},
		fact("Remember the mail relay scripts' checksum", nil, func() error {
			raw, err := os.ReadFile(trustSrc)
			if err != nil {
				return err
			}
			sum := sha1.Sum(raw) // the copy module's checksum
			b.Set.SetFact("authelia_mail_relay_scripts_digest", hex.EncodeToString(sum[:]))
			return nil
		}),
		{Name: "Deploy Authelia docker-compose.yml", Register: "authelia_compose_t",
			Build: b.Template("docker-compose.yml.j2", "/opt/authelia/docker-compose.yml", "root", "docker", "0640")},
		{Name: "Authelia | set flag if any config changed", Build: func(r *engine.Run) (engine.Resource, error) {
			changed = r.ChangedAny("authelia_cfg_t", "authelia_users_t", "authelia_compose_t", "authelia_env_t")
			b.Set.SetFact("authelia_configs_changed", changed)
			return nil, nil
		}},
	}
	if entry == "install" && deferred != nil {
		steps = append(steps, fact("Choose when to reconcile the Authelia containers", nil, func() error {
			// The package's bootstrap configuration does not expose the
			// site's HTTPS frontend. A fresh install still starts Authelia
			// before certificate renewal and delivery to the local relay.
			raw, err := os.ReadFile(b.Sys.Path("/etc/haproxy/haproxy.cfg"))
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			deferred.live = bytes.Contains(raw, []byte("\nfrontend fe_https\n"))
			deferred.changed = changed || force
			return nil
		}))
	}
	restart := func(r *engine.Run) bool { return entry == "config" && (changed || force) }
	start := func(r *engine.Run) bool {
		return entry == "install" && (changed || force) && (deferred == nil || !deferred.live)
	}
	steps = append(steps, autheliaStart(b, restart)...)
	return append(steps, autheliaStart(b, start)...)
}

var authCredential = regexp.MustCompile(`(?i)(@|authorization|cookie|credential|encryption.?key|jwt|password|recipient|secret|sender|token)`)

// autheliaStart transcribes start.yml (with check.yml and the helpers it
// includes) under the import's condition.
func autheliaStart(b *Builder, cond func(*engine.Run) bool) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	name := b.S("{{ authelia_container_name }}")
	version := b.S("{{ authelia_version | default('4.39.28') }}")
	offline := b.Bool("{{ easy_ha_proxy_offline_restore | default(false) | bool }}")
	env := []string{"COMPOSE_PROGRESS=plain", "DOCKER_CLI_HINTS=false"}
	redis := b.Bool("{{ authelia_session_redis_enabled | default(true) | bool }}")
	relayUsed := b.Bool("{{ mail_notify_enabled | default(false) | bool or mail_relay_server | default(false) | bool }}")

	validate := []string{"docker", "run", "--rm"}
	if offline {
		validate = append(validate, "--pull=never")
	}
	validate = append(validate, "-v", "/opt/authelia:/config", "authelia/authelia:"+version, "authelia", "config", "validate", "--config", "/config/configuration.yml")
	up := []string{"docker", "compose", "up", "--detach", "--force-recreate", "--remove-orphans"}
	if offline {
		up = append(up, "--pull", "never")
	}
	state := &poll{argv: []string{"docker", "inspect", "--format", "{{.State.Status}}", name}, tries: 12, delay: 5 * time.Second,
		until: func(out string, code int) bool { return code == 0 && trimmed(out) == "running" }}
	notRunning := func(r *engine.Run) bool { return state.ran && (state.code != 0 || trimmed(state.out) != "running") }
	ps := &poll{argv: []string{"env", "-C", root, "docker", "compose", "ps", "--all"}}
	logs := &poll{argv: []string{"/bin/sh", "-c", `exec docker logs --timestamps --tail 80 "$0" 2>&1`, name}}
	timeStatus := &poll{argv: []string{"timedatectl", "status"}}

	steps := []engine.Step{
		{Name: "Validate Authelia docker-compose.yml",
			Resource: &engine.Command{Argv: []string{"docker", "compose", "-f", "/opt/authelia/docker-compose.yml", "config", "--quiet"}}},
		{Name: "Validate Authelia configuration.yml via CLI in container", Resource: &engine.Command{Argv: validate}},
		{Name: "Pull Authelia stack images", Tags: restoreNet,
			Resource: &engine.Command{Argv: []string{"docker", "compose", "pull"}, Dir: root, Env: env, Retries: 3, Delay: 20 * time.Second}},
		b.holdAuthelia(),
	}
	steps = append(steps, autheliaSpool(b)...)
	steps = append(steps, autheliaDBBackup(b)...)
	steps = append(steps, autheliaRedisGuard(b, redis)...)
	steps = append(steps, []engine.Step{
		{Name: "Ensure Authelia stack is up", Resource: &rescueNote{
			Resource: &engine.Command{Argv: up, Dir: root, Env: env, Changes: true, Retries: 2, Delay: 10 * time.Second},
			cleanup: func(sys *engine.System) {
				if relayUsed {
					sys.Exec("docker", "start", "mail_relay")
				}
				sys.Exec("docker", "start", name)
			},
			msg: "Docker Compose could not reconcile the Authelia stack. If the legacy spool migration stopped Authelia, a best-effort " +
				"restart was attempted and the old relay spool was not deleted explicitly."}},
	}...)
	steps = append(steps, autheliaRelayFlush()...)
	steps = append(steps, []engine.Step{
		{Name: "Inspect Authelia container state after compose up", Resource: state},
		{Name: "Inspect Authelia compose status when container is not running", When: notRunning, Resource: ps},
		{Name: "Collect recent Authelia logs when startup fails", When: notRunning, Resource: logs},
		{Name: "Collect host time status when Authelia startup fails", When: notRunning, Resource: timeStatus},
		{Name: "Fail if Authelia container did not start", When: notRunning, Build: func(*engine.Run) (engine.Resource, error) {
			var kept []string
			for _, line := range strings.Split(strings.TrimRight(logs.out, "\n"), "\n") {
				if line != "" && !authCredential.MatchString(line) {
					kept = append(kept, line)
				}
			}
			// join('\n') inside {{ }}: Ansible doubles the backslash, so the
			// lines are joined by a backslash and an n, as before.
			shown := strings.Join(kept, `\n`)
			if shown == "" {
				shown = "no non-sensitive log lines collected"
			}
			times := trimmed(timeStatus.out)
			if times == "" {
				times = "not collected"
			}
			return nil, fmt.Errorf("Authelia container did not start after docker compose up.\ninspect rc=%d\ninspect stdout=%s\n"+
				"docker compose ps:\n%s\ntimedatectl status:\n%s\nsanitized docker logs (credential-related lines omitted):\n%s",
				state.code, trimmed(state.out), ps.out, times, shown)
		}},
		b.waitAuthelia("Wait for Authelia to listen on port 9091"),
	}...)
	for i := range steps {
		steps[i].When = andWhen(cond, steps[i].When)
	}
	return steps
}

func (b *Builder) waitAuthelia(name string) engine.Step {
	wait, _ := strconv.Atoi(b.S("{{ authelia_start_wait_timeout | int }}"))
	socket := b.S("{{ haproxy_socket | default('/run/haproxy/admin.sock', true) }}")
	return engine.Step{Name: name, Resource: &engine.Func{Desc: "wait for Authelia HTTP health",
		CheckFn: func(*engine.System) (engine.Change, error) {
			return engine.Change{Summary: "runs on apply", Run: true}, nil
		},
		ApplyFn: func(sys *engine.System) error {
			var proxy *haproxy.Client
			if b.autheliaHold != nil {
				proxy = haproxy.NewClient(sys.Path(socket))
				proxy.Timeout = time.Second
			}
			return waitAuthelia(time.Duration(wait)*time.Second, proxy)
		}}}
}

// Docker can accept TCP before the new process is ready. HAProxy must also
// finish its health checks before the installer releases new requests. When
// HAProxy itself is not running there is no traffic to gate, so the proxy
// check is skipped instead of failing the update for an external reason.
func waitAuthelia(timeout time.Duration, proxy *haproxy.Client) error {
	return waitAutheliaAt("http://127.0.0.1:9091/api/health", timeout, proxy)
}

func waitAutheliaAt(target string, timeout time.Duration, proxy *haproxy.Client) error {
	// Require several consecutive missing/refused socket polls before assuming
	// HAProxy is stopped, so a brief reload/restart socket rebind cannot drop
	// the hold marker before authelia_backend reports UP.
	const proxyDownConsecutive = 5
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	downPolls := 0
	for ctx.Err() == nil {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				if proxy == nil {
					return nil
				}
				rows, err := proxy.ShowStat(ctx)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
						downPolls++
						if downPolls >= proxyDownConsecutive {
							return nil
						}
					} else {
						downPolls = 0
					}
				} else {
					downPolls = 0
					for _, row := range rows {
						if row["pxname"] == "authelia_backend" && row["svname"] == "authelia" &&
							(row["status"] == "UP" || strings.HasPrefix(row["status"], "UP ")) {
							return nil
						}
					}
				}
			} else {
				downPolls = 0
			}
		} else {
			downPolls = 0
		}
		time.Sleep(250 * time.Millisecond)
	}
	if proxy == nil {
		return fmt.Errorf("timed out waiting for healthy Authelia at %s", target)
	}
	return fmt.Errorf("timed out waiting for healthy Authelia at %s and its HAProxy backend", target)
}

// autheliaDaemon is configd.yml, bansd.yml and usersd.yml's shape: the unit,
// daemon-reload, enable, restart if the unit changed, started.
func autheliaDaemon(b *Builder, daemon, register string, on bool) []engine.Step {
	when := func(*engine.Run) bool { return on }
	unit := daemon + ".service"
	return []engine.Step{
		{Name: daemon + " | Install systemd unit", When: when, Register: register,
			Build: b.Template(daemon+".service.j2", "/etc/systemd/system/"+unit, "root", "root", "0640")},
		{Name: daemon + " | systemd daemon-reload if unit changed", When: andWhen(when, Changed(register)), Resource: engine.DaemonReload{}},
		{Name: daemon + " | Enable service", When: when, Resource: Unit(unit, engine.Bool(true), "")},
		{Name: daemon + " | Restart service if changed", When: andWhen(when, Changed(register)), Resource: Unit(unit, nil, "restarted")},
		{Name: daemon + " | Ensure service started", When: when, Resource: Unit(unit, nil, "started")},
	}
}

func autheliaConfigd(b *Builder) []engine.Step {
	return append([]engine.Step{autheliaMailNotifyState(b)},
		autheliaDaemon(b, "authelia-configd", "authelia_configd_unit", b.Bool("{{ authelia_configd_enabled | default(true) | bool }}"))...)
}

func autheliaBansd(b *Builder) []engine.Step {
	return append([]engine.Step{{Name: "authelia-bans | Deploy helper script",
		Build: b.Template("authelia-bans.sh.j2", "{{ authelia_bans_script_path }}", "root", "root", "{{ authelia_bans_script_mode }}")}},
		autheliaDaemon(b, "authelia-bansd", "authelia_bansd_unit", b.Bool("{{ authelia_bans_daemon_enabled | default(true) | bool }}"))...)
}

func autheliaUsersd(b *Builder) []engine.Step {
	return autheliaDaemon(b, "authelia-usersd", "authelia_usersd_unit", true)
}

// whenEnabled is a task file's outer block: when authelia_enabled.
func whenEnabled(b *Builder, steps []engine.Step) []engine.Step {
	enabled := b.Bool("{{ authelia_enabled | default(false) | bool }}")
	for i := range steps {
		steps[i].When = andWhen(func(*engine.Run) bool { return enabled }, steps[i].When)
	}
	return steps
}

// autheliaConfigEntry is the config entry (config.yml): the files, then
// restart.yml when one of them changed or a restart is forced.
func autheliaConfigEntry(b *Builder) []engine.Step {
	return whenEnabled(b, autheliaConfig(b, b.S("{{ task_stage | default('install') }}")))
}

// autheliaDaemonsEntry is daemons.yml: usersd, bansd, configd, in its order.
func autheliaDaemonsEntry(b *Builder) []engine.Step {
	steps := append(autheliaUsersd(b), autheliaBansd(b)...)
	return whenEnabled(b, append(steps, autheliaConfigd(b)...))
}

// autheliaSpool is mail_relay_spool.yml with its rescue (start.yml and
// update.yml both run it).
func autheliaSpool(b *Builder) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	apply := func(r *engine.Run) bool { return r.Mode == engine.Apply }
	return []engine.Step{
		{Name: "Safely migrate the legacy container-layer mail relay spool", When: apply,
			Build: func(*engine.Run) (engine.Resource, error) {
				script, err := b.Set.Render(autheliaSpoolMigration)
				if err != nil {
					return nil, err
				}
				return &rescueNote{Resource: &engine.Command{Argv: []string{"/bin/bash", "-c", script}, Dir: root,
					ChangedWhen: func(out string, _ int) bool { return trimmed(out) == "migrated" }},
					msg: "The legacy mail_relay spool could not be migrated safely. Its container and queue were preserved or recovered. " +
						"Verify Docker, let any queued mail drain, and retry the update."}, nil
			}},
	}
}

// autheliaDBBackup is db_backup.yml: the database copied before a different
// Authelia image starts on it.
func autheliaDBBackup(b *Builder) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	name := b.S("{{ authelia_container_name }}")
	version := b.S("{{ authelia_version | default('4.39.28') }}")
	running := &poll{argv: []string{"docker", "inspect", "--format", "{{.Image}} {{.Config.Image}}", name}, planRead: true}
	target := &poll{argv: []string{"docker", "image", "inspect", "--format", "{{.Id}}", "authelia/authelia:" + version}, planRead: true}
	return []engine.Step{
		{Name: "Read the image the running Authelia container was created from", Resource: running},
		{Name: "Read the image Authelia is about to run", Resource: target},
		{Name: "Copy the Authelia database before a different image starts on it",
			When: func(*engine.Run) bool {
				fields := strings.Split(trimmed(running.out), " ")
				return running.code == 0 && target.code == 0 && fields[0] != trimmed(target.out)
			},
			Build: func(*engine.Run) (engine.Resource, error) {
				// The copy is labelled with the image it can be restored under.
				fields := strings.Split(trimmed(running.out), " ")
				source := root + "/" + filepath.Base(b.S("{{ authelia_storage_local_path | default('/config/db.sqlite3') }}"))
				dir := b.S("{{ authelia_db_backup_dir }}")
				keep, _ := strconv.Atoi(b.S("{{ authelia_db_backup_keep | string }}"))
				return &engine.Func{Desc: "copy " + source + " to " + dir,
					CheckFn: func(sys *engine.System) (engine.Change, error) {
						fi, err := os.Lstat(sys.Path(source))
						if os.IsNotExist(err) {
							return engine.Change{Summary: "no database at " + source + "; nothing to copy"}, nil
						}
						if err != nil {
							return engine.Change{}, err
						}
						if !fi.Mode().IsRegular() {
							return engine.Change{}, fmt.Errorf("Authelia database is not a regular file: %s", source)
						}
						return engine.Change{Needed: true, Summary: "copy the database"}, nil
					},
					ApplyFn: func(sys *engine.System) error {
						if _, err := tools.CopyAutheliaDB(sys.Path(source), sys.Path(dir), fields[len(fields)-1], keep); err != nil {
							return fmt.Errorf("Authelia database backup failed: %w", err)
						}
						return nil
					}}, nil
			}},
	}
}

// autheliaRedisGuard is redis_dump_guard.yml, included when redis is on.
func autheliaRedisGuard(b *Builder, redis bool) []engine.Step {
	dump := b.S("{{ authelia_redis_data_dir }}") + "/dump.rdb"
	dumpCheck := &poll{argv: []string{"docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true", "--user", b.S("{{ authelia_redis_uid }}:{{ authelia_redis_gid }}"),
		"--volume", b.S("{{ authelia_redis_data_dir }}") + ":/data:ro", "--entrypoint", "redis-check-rdb", b.S("{{ authelia_redis_image }}"), "/data/dump.rdb"},
		planRead: true}
	unreadable := func(r *engine.Run) bool { return dumpCheck.ran && dumpCheck.code == 1 }
	return []engine.Step{
		{Name: "Let the Redis image about to run check the session dump",
			When: func(*engine.Run) bool { return redis && b.Exists(dump, false) }, Resource: dumpCheck},
		{Name: "Stop the Redis that wrote the dump", When: func(r *engine.Run) bool { return redis && unreadable(r) },
			Resource: &engine.Command{Argv: []string{"docker", "stop", "authelia-redis"}, Changes: true, IgnoreErrors: true}},
		{Name: "Move the unreadable dump out of the way", When: func(r *engine.Run) bool { return redis && unreadable(r) },
			Build: func(*engine.Run) (engine.Resource, error) {
				return &engine.Command{Argv: []string{"mv", "--no-clobber", dump, dump + ".unreadable-" + time.Now().UTC().Format("20060102T150405Z")},
					Changes: true}, nil
			}},
		{Name: "Say why everyone has to sign in again", When: func(r *engine.Run) bool { return redis && unreadable(r) },
			Resource: report(b.S("{{ authelia_redis_image }}") + " cannot read the session dump an earlier Redis wrote, so it was moved aside in " +
				b.S("{{ authelia_redis_data_dir }}") + " and Redis starts empty. Signed-in users have to sign in again.")},
	}
}

// autheliaRelayFlush is mail_relay_flush.yml.
func autheliaRelayFlush() []engine.Step {
	relay := &poll{argv: []string{"docker", "inspect", "--format", "{{.State.Running}}", "mail_relay"}}
	return []engine.Step{
		{Name: "See whether the mail relay is running", Resource: relay},
		{Name: "Send the mail the relay holds back", When: func(*engine.Run) bool { return relay.ran && trimmed(relay.out) == "true" },
			Resource: &poll{argv: []string{"docker", "exec", "mail_relay", "postqueue", "-f"}, tries: 3, delay: 3 * time.Second,
				until: func(_ string, code int) bool { return code == 0 }}},
	}
}

// autheliaUpdate is update.yml (aut-update): the current files rendered, the
// images pulled, the same guards as start.yml, compose up (no forced
// recreate), the relay flush and the port wait.
func autheliaUpdate(b *Builder) []engine.Step {
	root := b.S("{{ authelia_root_dir }}")
	name := b.S("{{ authelia_container_name }}")
	env := []string{"COMPOSE_PROGRESS=plain", "DOCKER_CLI_HINTS=false"}
	redis := b.Bool("{{ authelia_session_redis_enabled | default(true) | bool }}")
	relayUsed := b.Bool("{{ mail_notify_enabled | default(false) | bool or mail_relay_server | default(false) | bool }}")
	trustSrc := filepath.Join(b.RoleDir, "files", "mail_relay.d", "10-trust.sh")
	steps := []engine.Step{
		{Name: "Ensure Docker daemon is running", Resource: Unit("docker", engine.Bool(true), "started")},
		autheliaMailNotifyState(b),
		{Name: "Render the current mail relay environment before migration",
			Build: b.Template("authelia.env.j2", "{{ authelia_env_file }}", "root", "root", "0600")},
		{Name: "Create the mail relay start-up scripts directory", Resource: b.Dir(root+"/mail_relay.d", "root", "root", "0755")},
		{Name: "Install the mail relay trust settings", Register: "authelia_mail_relay_trust",
			Build: b.CopyFile("mail_relay.d/10-trust.sh", root+"/mail_relay.d/10-trust.sh", "root", "root", "0644")},
		fact("Remember the mail relay scripts' checksum", nil, func() error {
			raw, err := os.ReadFile(trustSrc)
			if err != nil {
				return err
			}
			sum := sha1.Sum(raw)
			b.Set.SetFact("authelia_mail_relay_scripts_digest", hex.EncodeToString(sum[:]))
			return nil
		}),
		{Name: "Render the current Authelia Compose definition before migration",
			Build: b.Template("docker-compose.yml.j2", root+"/docker-compose.yml", "root", "docker", "0640")},
		{Name: "Pull Authelia stack images", Resource: &engine.Command{Argv: []string{"docker", "compose", "pull"}, Dir: root, Env: env}},
		b.holdAuthelia(),
	}
	steps = append(steps, autheliaSpool(b)...)
	steps = append(steps, autheliaDBBackup(b)...)
	steps = append(steps, autheliaRedisGuard(b, redis)...)
	steps = append(steps, engine.Step{Name: "Reconcile Authelia stack after image pull", Resource: &rescueNote{
		Resource: &engine.Command{Argv: []string{"docker", "compose", "up", "--detach", "--remove-orphans"}, Dir: root, Env: env, MergeStderr: true,
			ChangedWhen: func(out string, _ int) bool { return composeChanged.MatchString(out) }},
		cleanup: func(sys *engine.System) {
			if relayUsed {
				sys.Exec("docker", "start", "mail_relay")
			}
			sys.Exec("docker", "start", name)
		},
		msg: "Docker Compose could not reconcile the updated Authelia stack. A best-effort Authelia restart was attempted after spool migration."}})
	steps = append(steps, autheliaRelayFlush()...)
	steps = append(steps, b.waitAuthelia("Wait for Authelia after image update"))
	return whenEnabled(b, steps)
}
