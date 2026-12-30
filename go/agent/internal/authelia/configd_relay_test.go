package authelia

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const relayDocker = `#!/bin/sh
S="$(dirname "$0")"
echo "$*" >> "$S/calls"
case "$1" in
 inspect) case "$3" in *Mounts*) echo '[{"Type":"volume","Name":"easy-ha-proxy-mail-relay-spool","Destination":"/var/spool/postfix"}]';; *) echo 'running|healthy';; esac;;
 stop) [ "$2" = authelia ] && echo stopped > "$S/state";;
 start) [ "$2" = authelia ] && echo running > "$S/state";;
 restart) [ -e "$S/restart-fails" ] && exit 1; [ "$2" = authelia ] && echo running > "$S/state";;
 image) [ -e "$S/image-absent" ] && exit 1;;
 compose) case "$*" in *" pull "*) while [ -e "$S/pull-waits" ]; do touch "$S/pulling"; sleep 0.05; done;; esac;;
esac
case "$1" in
 compose) [ -e "$S/compose-fails" ] && exit 1;;
esac
exit 0
`

// relayConfigd is an authelia-configd over a relay stack in a temporary
// directory; security is the relay's certificate check, as Postfix names it.
func relayConfigd(t *testing.T, security string) (*Configd, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("data/configuration.yml", "notifier:\n  smtp:\n    timeout: 10s\n    sender: a@example.com\n    subject: x\n"+
		"    startup_check_address: b@example.com\n    address: smtp://mail_relay:25\n", 0o640)
	write("stack/.env", "SMTP_SERVER=\"smtp.example.com\"\nSMTP_PORT=\"587\"\nSMTP_USERNAME=\"u\"\nSMTP_PASSWORD=\"p\"\n"+
		"EASY_HA_PROXY_SMTP_TLS_MODE=\"starttls\"\nPOSTFIX_smtp_tls_security_level=\""+security+"\"\n", 0o640)
	write("stack/docker-compose.yml", "services:\n  mail_relay:\n    image: x\n", 0o640)
	write("managed/vars.yml", "root_domain: example.com\nmail_notify_enabled: true\nmail_smtp_host: smtp.example.com\n"+
		"mail_smtp_port: 587\nmail_smtp_user: u\nmail_smtp_tls_skip_verify: true\n", 0o600)
	write("managed/authelia.yml", "authelia_enabled: true\nmail_smtp_tls_skip_verify: false\nmail_smtp_timeout: 10s\n", 0o600)
	write("managed/secrets.yml", "mail_smtp_pass: p\n", 0o600)
	write("docker", relayDocker, 0o755)
	write("state", "running\n", 0o600)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"OK"}`)
	}))
	t.Cleanup(server.Close)
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	number, _ := strconv.Atoi(port)
	proxy, err := net.Listen("unix", filepath.Join(dir, "haproxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	go func() {
		for {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 64))
			fmt.Fprint(conn, "# pxname,svname,status,\nauthelia_backend,authelia,UP,\n")
			conn.Close()
		}
	}()
	return NewConfigd(ConfigdOptions{ConfigFile: dir + "/data/configuration.yml", EnvFile: dir + "/stack/.env",
		ComposeFile: dir + "/stack/docker-compose.yml", ManagedConfigDir: dir + "/managed", MailLockFile: dir + "/lock/mail.lock",
		DockerBin: dir + "/docker", AutheliaContainer: "authelia", RestartHost: host, RestartPort: number, RestartTimeout: 5,
		HAProxyRuntimeSocket: dir + "/haproxy.sock",
		MailTestCooldown:     5, MailTestResultTimeout: 3}), dir
}

func mailCall(t *testing.T, c *Configd, request string) map[string]any {
	t.Helper()
	c.turn.Lock()
	defer c.turn.Unlock()
	reply, err := c.HandleRequest(req(t, request), 0)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func saveRelay(t *testing.T, c *Configd, port int, skip bool) map[string]any {
	t.Helper()
	return mailCall(t, c, relayRequest(t, c, port, skip))
}

func relayRequest(t *testing.T, c *Configd, port int, skip bool) string {
	t.Helper()
	view := mailCall(t, c, `{"action":"mail_view"}`)
	if view["ok"] != true {
		t.Fatalf("mail_view: %v", view)
	}
	return fmt.Sprintf(`{"action":"mail_update","apply":true,"revision":"%s","settings":{"mode":"relay",`+
		`"host":"smtp.example.com","port":%d,"username":"u","password_action":"keep","password":"","sender":"a@example.com",`+
		`"recipient":"b@example.com","subject":"x","timeout":"10s","tls_mode":"starttls","tls_skip_verify":%v}}`,
		view["revision"], port, skip)
}

func contents(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// authelia.yml is read after vars.yml, so the choice has to be there or the
// next update turns the certificate check on again and the mail stops.
func TestTheRelayCertificateChoiceIsSavedWhereAnUpdateReadsIt(t *testing.T) {
	c, dir := relayConfigd(t, "verify")
	settings := mailCall(t, c, `{"action":"mail_view"}`)["settings"].(map[string]any)
	if settings["tls_skip_verify"] != false {
		t.Fatal("the page must show what the relay runs with, not what vars.yml says")
	}
	if reply := saveRelay(t, c, 587, true); reply["ok"] != true || reply["applied"] != true {
		t.Fatalf("save: %v", reply)
	}
	if text := contents(t, dir+"/managed/authelia.yml"); !strings.Contains(text, "mail_smtp_tls_skip_verify: true") {
		t.Errorf("authelia.yml:\n%s", text)
	}
	if text := contents(t, dir+"/managed/vars.yml"); strings.Contains(text, "mail_smtp_tls_skip_verify") {
		t.Errorf("vars.yml keeps a second copy:\n%s", text)
	}
	if text := contents(t, dir+"/stack/.env"); !strings.Contains(text, `POSTFIX_smtp_tls_security_level="encrypt"`) {
		t.Errorf(".env:\n%s", text)
	}
	if info, err := os.Stat(dir + "/stack/.env"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf(".env: %v %v", info.Mode(), err)
	}
	if !strings.Contains(contents(t, dir+"/calls"), "compose -f "+dir+"/stack/docker-compose.yml --profile mail-relay up") {
		t.Error("the relay was not recreated")
	}
	settings = mailCall(t, c, `{"action":"mail_view"}`)["settings"].(map[string]any)
	if settings["tls_skip_verify"] != true {
		t.Error("the page does not show the saved choice")
	}
}

// When neither the new nor the previous relay comes up, Authelia still has to
// run: without it nobody can open the panel to repair the settings.
func TestAFailedRelayRollbackLeavesAutheliaRunning(t *testing.T) {
	for _, broken := range [][]string{{"compose-fails"}, {"restart-fails"}, {"compose-fails", "restart-fails"}} {
		c, dir := relayConfigd(t, "verify")
		for _, name := range broken {
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env := contents(t, dir+"/stack/.env")
		reply := saveRelay(t, c, 465, false)
		if reply["ok"] != false || reply["rolled_back"] != false {
			t.Errorf("%v: reply %v", broken, reply)
		}
		if state := contents(t, dir+"/state"); state != "running\n" {
			t.Errorf("%v: Authelia is %s", broken, state)
		}
		if strings.Contains(fmt.Sprint(reply["error"]), "did not come back") {
			t.Errorf("%v: %v", broken, reply["error"])
		}
		if contents(t, dir+"/stack/.env") != env {
			t.Errorf("%v: the previous .env was not restored", broken)
		}
	}
}

// With mail off no update downloads the relay's image: the first switch does,
// and nobody can sign in while Authelia is stopped.
func TestTheRelayImageIsDownloadedWhileAutheliaRuns(t *testing.T) {
	c, dir := relayConfigd(t, "verify")
	for _, name := range []string{"image-absent", "compose-fails"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := contents(t, dir+"/stack/.env")
	reply := saveRelay(t, c, 465, false)
	if reply["ok"] != false || !strings.Contains(fmt.Sprint(reply["error"]), "could not be downloaded, so nothing was changed") {
		t.Fatalf("reply %v", reply)
	}
	calls := contents(t, dir+"/calls")
	if !strings.Contains(calls, "--profile mail-relay pull mail_relay") || strings.Contains(calls, "stop authelia") ||
		strings.Contains(calls, "restart authelia") || contents(t, dir+"/stack/.env") != env {
		t.Fatalf("a failed download touched the stack:\n%s", calls)
	}
	if err := os.Remove(filepath.Join(dir, "compose-fails")); err != nil {
		t.Fatal(err)
	}
	if reply := saveRelay(t, c, 465, false); reply["ok"] != true {
		t.Fatalf("reply %v", reply)
	}
	calls = strings.TrimPrefix(contents(t, dir+"/calls"), calls)
	pull, stop := strings.Index(calls, " pull mail_relay"), strings.Index(calls, "stop authelia")
	if pull < 0 || stop < pull {
		t.Fatalf("the download does not come first:\n%s", calls)
	}
}

// The download takes minutes on a slow line. Other pages work meanwhile, and
// what they save is not overwritten by the mail settings read before it.
func TestOtherRequestsAreServedWhileTheRelayImageDownloads(t *testing.T) {
	for name, changed := range map[string]bool{"nothing changed": false, "the configuration changed": true} {
		t.Run(name, func(t *testing.T) {
			c, dir := relayConfigd(t, "verify")
			waits := filepath.Join(dir, "pull-waits")
			for _, path := range []string{waits, filepath.Join(dir, "image-absent")} {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ln, err := net.Listen("unix", filepath.Join(dir, "configd.sock"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			served := make(chan error, 1)
			go func() { served <- c.Serve(ctx, ln) }()
			t.Cleanup(func() {
				_ = os.Remove(waits)
				cancel()
				select {
				case err := <-served:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(20 * time.Second):
					t.Error("the daemon did not stop")
				}
			})
			ask := func(request string) (string, error) {
				conn, err := net.Dial("unix", ln.Addr().String())
				if err != nil {
					return "", err
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				if _, err := fmt.Fprintln(conn, request); err != nil {
					return "", err
				}
				raw, err := io.ReadAll(conn)
				return string(raw), err
			}
			save := relayRequest(t, c, 465, false)
			saved := make(chan string, 1)
			go func() {
				reply, err := ask(save)
				saved <- fmt.Sprint(reply, err)
			}()
			for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(dir, "pulling")); err == nil {
					break
				}
				if time.Since(start) > 20*time.Second {
					t.Fatal("the download did not start")
				}
			}
			for _, action := range []string{"config_view", "mail_view"} {
				if reply, err := ask(`{"action":"` + action + `"}`); err != nil || !strings.Contains(reply, `"ok": true`) {
					t.Fatalf("%s during the download: %s %v", action, reply, err)
				}
			}
			if changed {
				if reply, err := ask(`{"action":"settings_update","config":{"session":{"expiration":"15m"}}}`); err != nil || !strings.Contains(reply, `"ok": true`) {
					t.Fatalf("settings_update during the download: %s %v", reply, err)
				}
			}
			if err := os.Remove(waits); err != nil {
				t.Fatal(err)
			}
			reply := <-saved
			env, calls := contents(t, dir+"/stack/.env"), contents(t, dir+"/calls")
			if !changed {
				if !strings.Contains(reply, `"applied": true`) || !strings.Contains(env, "465") {
					t.Fatalf("reply %s\n%s", reply, env)
				}
				return
			}
			if !strings.Contains(reply, `"conflict": true`) || !strings.Contains(reply, "Reload them and review your changes") ||
				strings.Contains(env, "465") || strings.Contains(calls, "stop authelia") {
				t.Fatalf("reply %s\n%s\n%s", reply, env, calls)
			}
			if text := contents(t, c.Opts.ConfigFile); !strings.Contains(text, "expiration: 15m") {
				t.Fatalf("the other change is lost:\n%s", text)
			}
		})
	}
}

func TestMailSettingsRefuseStackFilesOfAnotherOwner(t *testing.T) {
	for _, name := range []string{".env", "docker-compose.yml"} {
		c, dir := relayConfigd(t, "verify")
		path := filepath.Join(dir, "stack", name)
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 19010, 19010); err != nil {
				t.Fatal(err)
			}
		} else {
			// Another owner's file that an ordinary user can read.
			path = "/etc/passwd"
		}
		if name == ".env" {
			c.Opts.EnvFile = path
		} else {
			c.Opts.ComposeFile = path
		}
		if _, err := c.loadMailState(); err == nil || !strings.Contains(err.Error(), "does not belong to root") {
			t.Errorf("%s: %v", name, err)
		}
		if reply := mailCall(t, c, `{"action":"mail_view"}`); reply["ok"] != false {
			t.Errorf("%s: %v", name, reply)
		}
	}
}
