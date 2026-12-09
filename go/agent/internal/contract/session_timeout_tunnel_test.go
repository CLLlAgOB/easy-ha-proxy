package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/jinja"
)

// A site's session_timeout has to hold on both sides of a tunnel. RD Gateway
// users on a gateway were dropped from their remote desktops: the site had
// session_timeout 15h, which reached only "timeout server", so once the
// HTTPS channel became a WebSocket tunnel the frontend's 300 s client timeout
// still applied. With the picture travelling over UDP the channel stayed
// silent, and HAProxy closed it after five quiet minutes (termination state
// cD in the log), taking the session with it.

func sessionTimeoutRender(t *testing.T, sessionTimeout string) string {
	t.Helper()
	dir := filepath.Join(repoRoot(t), filepath.FromSlash(errExcludeTemplateDir))
	env := jinja.NewEnvironment(func(name string) (string, error) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		return string(raw), err
	})
	env.Autoescape = false
	env.TrimBlocks = true
	env.LstripBlocks = true
	env.Filters["regex_replace"] = jinja.RegexReplaceFilter
	env.Filters["combine"] = jinja.CombineFilter
	vars := errExcludeVars(nil)
	if sessionTimeout != "" {
		vars["sites"].([]any)[0].(map[string]any)["session_timeout"] = sessionTimeout
	}
	rendered, err := env.Render("haproxy.cfg.j2", vars)
	if err != nil {
		t.Fatal(err)
	}
	return rendered
}

// sessionTimeoutBackend is the site's own backend section, up to the next
// section, so a timeout written elsewhere cannot satisfy the test.
func sessionTimeoutBackend(t *testing.T, rendered string) string {
	t.Helper()
	start := strings.Index(rendered, "\nbackend be_mail_example_com\n")
	if start < 0 {
		t.Fatal("no backend for the site")
	}
	section := rendered[start+1:]
	for _, head := range []string{"\nbackend ", "\nfrontend ", "\nlisten "} {
		if end := strings.Index(section, head); end >= 0 {
			section = section[:end]
		}
	}
	return section
}

func TestSessionTimeoutAlsoLimitsTheTunnel(t *testing.T) {
	backend := sessionTimeoutBackend(t, sessionTimeoutRender(t, "15h"))
	mustContain(t, backend, "timeout server 15h", "site backend")
	mustContain(t, backend, "timeout tunnel 15h", "site backend")
}

func TestNoSessionTimeoutLeavesTheTunnelToDefaults(t *testing.T) {
	backend := sessionTimeoutBackend(t, sessionTimeoutRender(t, ""))
	errExcludeAbsent(t, backend, "timeout tunnel", "site backend")
	errExcludeAbsent(t, backend, "timeout server", "site backend")
}

func TestSessionTimeoutHelpIsTranslatedWhole(t *testing.T) {
	const sentence = "The same limit applies to a silent WebSocket or RD Gateway connection before HAProxy closes it."
	mustContain(t, read(t, webDir+"/templates/haproxy_site_edit.html"), sentence, "haproxy_site_edit.html")
	mustContain(t, read(t, webDir+"/translations/ru/backend.json"), `"`+sentence+`": "`, "ru/backend.json")
}
