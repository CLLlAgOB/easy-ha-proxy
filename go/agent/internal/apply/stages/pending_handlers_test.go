package stages

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func pendingRun(t *testing.T, root string) (Context, *engine.Run) {
	t.Helper()
	sys := &engine.System{Root: root}
	run := engine.NewRun(engine.Apply, sys, nil)
	ctx := Context{Sys: sys, Shared: map[string]any{}}
	OpenPendingHandlers(ctx, run)
	return ctx, run
}

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestARetryRunsTheHandlersTheStoppedRunLeft(t *testing.T) {
	for _, tc := range []struct {
		name      string
		left      []string
		noHAProxy bool
		note      string
		want      []string
	}{
		{name: "nothing left"},
		{name: "configuration", left: []string{validateHaproxy, applyHaproxy}, want: []string{validateHaproxy, applyHaproxy}},
		{name: "apply only is checked first", left: []string{applyHaproxy}, want: []string{validateHaproxy, applyHaproxy}},
		{name: "certificates", left: []string{buildPEMs}, want: []string{buildPEMs, validateHaproxy, applyHaproxy}},
		{name: "recording needs its own run", left: []string{recordAppliedHAProxy}},
		{name: "handler of another version", left: []string{"gone", applyHaproxy}, want: []string{validateHaproxy, applyHaproxy}},
		{name: "HAProxy is not installed yet", left: []string{validateHaproxy, applyHaproxy}, noHAProxy: true},
		{name: "unreadable note", note: "{", want: []string{validateHaproxy, applyHaproxy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if !tc.noHAProxy {
				putFile(t, filepath.Join(root, "usr/sbin/haproxy"), "")
			}
			if tc.note != "" {
				putFile(t, filepath.Join(root, PendingHandlersPath), tc.note)
			}
			_, first := pendingRun(t, root)
			first.Notify(tc.left...)

			ctx, retry := pendingRun(t, root)
			if got := retry.Notified(); len(got) != 0 {
				t.Fatalf("notified before the stages ran: %v", got)
			}
			resumeHandlers(ctx, retry)
			var ran []string
			if err := flushHandlers(retry, "", func(h Part) error { ran = append(ran, h.File); return nil }); err != nil {
				t.Fatal(err)
			}
			slices.Sort(ran)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(ran, want) {
				t.Fatalf("ran %v, want %v", ran, want)
			}
			_, third := pendingRun(t, root)
			for _, name := range third.Pending.Handlers() {
				if slices.Contains(tc.want, name) {
					t.Errorf("%s is still owed after it ran", name)
				}
			}
		})
	}
}

func TestAFailedHandlerStaysOwed(t *testing.T) {
	root := t.TempDir()
	putFile(t, filepath.Join(root, "usr/sbin/haproxy"), "")
	_, run := pendingRun(t, root)
	run.Notify(validateHaproxy, applyHaproxy)
	if err := flushHandlers(run, "", func(h Part) error {
		if h.File == applyHaproxy {
			return fmt.Errorf("no reload")
		}
		return nil
	}); err == nil {
		t.Fatal("the failure was lost")
	}
	_, next := pendingRun(t, root)
	if got := next.Pending.Handlers(); !slices.Equal(got, []string{applyHaproxy}) {
		t.Fatalf("owed %v", got)
	}
}

// HAProxy keeps the environment of its start through every reload. After a
// rollback the file is unchanged in this run and still differs from it.
func TestHAProxyRestartsWhenItRunsWithAnotherSecret(t *testing.T) {
	part := Part{Name: "haproxy/handlers", Role: "haproxy", File: "handlers"}
	set := mustSet(t, repoRoot(t), part)
	secret, err := set.Render("{{ haproxy_admin_proxy_secret }}")
	if err != nil || secret == "" {
		t.Fatalf("secret: %q %v", secret, err)
	}
	for _, tc := range []struct {
		name, pid, environ string
		want               string
	}{
		{"same secret", "41\n", "PATH=/bin\x00HAPROXY_ADMIN_PROXY_SECRET=" + secret + "\x00", "reload"},
		{"another secret", "41\n", "HAPROXY_ADMIN_PROXY_SECRET=" + strings.Repeat("o", 40) + "\x00", "restart"},
		{"started without one", "41\n", "PATH=/bin\x00", "restart"},
		{"not running", "0\n", "", "reload"},
		{"unreadable", "42\n", "", "reload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			sys := &engine.System{Root: t.TempDir(), Exec: func(name string, args ...string) (string, int, error) {
				if len(args) > 0 && args[0] == "show" {
					return tc.pid, 0, nil
				}
				calls = append(calls, args[0])
				return "", 0, nil
			}, ExecEnv: func([]string, string, ...string) (string, int, error) { return "", 0, nil }}
			putFile(t, sys.Path("/proc/41/environ"), tc.environ)
			b := &Builder{Set: set, Sys: sys, Shared: map[string]any{}}
			if err := engine.NewRun(engine.Apply, sys, nil).Do("handlers", handlerApplyHaproxy(b)); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(calls, []string{tc.want}) {
				t.Fatalf("systemctl %v, want %s", calls, tc.want)
			}
		})
	}
}

// A restore puts the archive's files next to the host's haproxy.cfg: the
// updater must not check or reload that mix, HAProxy follows with the
// restored configuration.
func TestAGeoIPUpdateInARestoreLeavesHAProxyToItsOwnStage(t *testing.T) {
	for _, restored := range []bool{false, true} {
		var calls []string
		sys := &engine.System{Root: t.TempDir(), Exec: func(name string, args ...string) (string, int, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return "", 0, nil
		}}
		steps := buildPart(t, "geoip_acl/geoip", sys, map[string]any{"haproxy_apply_restored_config": restored})
		run := engine.NewRun(engine.Apply, sys, nil)
		if err := run.Do("geoip", pick(t, steps, "Stop a running GeoIP update before the restore's own",
			"Build the current local GeoIP release through its systemd unit")); err != nil {
			t.Fatal(err)
		}
		want, notified := []string{"systemctl start easy-ha-proxy-geoip-update.service"}, []string(nil)
		if restored {
			want = []string{"systemctl stop easy-ha-proxy-geoip-update.timer easy-ha-proxy-geoip-update.service",
				"/usr/local/bin/update-geoip.sh --skip-reload"}
			notified = []string{validateHaproxy, applyHaproxy}
		}
		if !slices.EqualFunc(calls, want, strings.Contains) {
			t.Errorf("restored %v: calls %q", restored, calls)
		}
		if got := run.Notified(); !slices.Equal(got, notified) {
			t.Errorf("restored %v: notified %v", restored, got)
		}
	}
}
