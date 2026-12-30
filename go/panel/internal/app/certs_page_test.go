package app

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/config"
	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/security"
)

// certdPanel is a panel whose certificate service gives these answers.
func certdPanel(t *testing.T, answers map[string]string) *App {
	t.Helper()
	dir := t.TempDir()
	socket := filepath.Join(dir, "certd.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := answers[strings.TrimPrefix(r.URL.Path, "/api/v1/certs/")]
		if answer == "" {
			answer = `{"ok":true}`
		}
		_, _ = io.WriteString(w, answer)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	a := New(&config.Config{SecretKey: "test-secret", AuditDatabase: filepath.Join(dir, "audit.db")}, nil, "../../web/templates")
	a.Deps.clients = daemon.New(daemon.Config{CertdSocket: socket})
	return a
}

func (a *App) certPage(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	endpoint := "routes.haproxy_certs_page"
	if strings.HasSuffix(r.URL.Path, "/restore") {
		endpoint = "routes.haproxy_certs_restore"
	}
	c := &Ctx{App: a, W: w, R: r, Endpoint: endpoint, ID: &security.Identity{User: "admin"}}
	if err := a.handlers[endpoint](c); err != nil {
		t.Fatal(err)
	}
	return w
}

func upload(t *testing.T, path, file string, fields map[string]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for name, value := range fields {
		_ = form.WriteField(name, value)
	}
	part, _ := form.CreateFormFile(file, "upload")
	_, _ = part.Write([]byte("content"))
	_ = form.Close()
	r := httptest.NewRequest(http.MethodPost, path, &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	return r
}

// The restore answered with a bare redirect, so a certificate that cannot
// renew was reported to nobody.
func TestTheCertificateRestoreSaysWhatItDid(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		want         []string
	}{
		{"restored", `{"ok":true,"written_files":9,"skipped_entries":2,"warnings":["Issue them again: a.example.org"],"not_in_zip":"The ZIP has no standbys."}`,
			[]string{"Files written: 9. Entries skipped: 2.", "Issue them again: a.example.org", "The ZIP has no standbys.", "border-warning"}},
		{"refused list lost", `{"ok":false,"message":"long","written_files":9,"skipped_entries":2,"warnings":["The list is missing."]}`,
			[]string{"restored with errors", "The list is missing.", "border-error"}},
		{"HAProxy", `{"ok":false,"message":"long","written_files":9,"pem_rc":1,"pem_stderr":"bad certificate"}`,
			[]string{"HAProxy did not load them", "bad certificate"}},
		{"not a ZIP", `{"ok":false,"error":"not a valid ZIP archive"}`, []string{"was not restored", "not a valid ZIP archive"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := certdPanel(t, map[string]string{"restore": tc.answer})
			answer := a.certPage(t, upload(t, "/haproxy/certs/restore", "archive", nil))
			page := httptest.NewRequest(http.MethodGet, "/haproxy/certs", nil)
			for _, cookie := range answer.Result().Cookies() {
				page.AddCookie(cookie)
			}
			html := a.certPage(t, page).Body.String()
			for _, want := range tc.want {
				if !strings.Contains(html, want) {
					t.Errorf("the page does not say %q", want)
				}
			}
		})
	}
	// The browser drops a cookie over 4 KiB, and the messages with it.
	many := strings.Repeat(`"`+strings.Repeat("w", 900)+`",`, 40)
	a := certdPanel(t, map[string]string{"restore": `{"ok":false,"written_files":9,"pem_rc":1,"pem_stderr":"` + strings.Repeat("e", 9000) +
		`","warnings":[` + strings.TrimSuffix(many, ",") + `],"not_in_zip":"` + strings.Repeat("z", 200) + `"}`})
	if cookie := a.certPage(t, upload(t, "/haproxy/certs/restore", "archive", nil)).Header().Get("Set-Cookie"); cookie == "" || len(cookie) > 4000 {
		t.Fatalf("cookie of %d bytes", len(cookie))
	}
}

func TestALongListOfNamesSaysHowManyAreLeftOut(t *testing.T) {
	names := make([]string, 12)
	for i := range names {
		names[i] = fmt.Sprintf("site%02d.example.org", i)
	}
	lead := strings.Repeat("w", 170) + ": "
	a := certdPanel(t, map[string]string{"restore": `{"ok":true,"warnings":["` + lead + strings.Join(names, ", ") + `"]}`})
	answer := a.certPage(t, upload(t, "/haproxy/certs/restore", "archive", nil))
	page := httptest.NewRequest(http.MethodGet, "/haproxy/certs", nil)
	for _, cookie := range answer.Result().Cookies() {
		page.AddCookie(cookie)
	}
	html := a.certPage(t, page).Body.String()
	if !strings.Contains(html, lead+"site00.example.org, site01.example.org … and 10 more<") || !strings.Contains(html, "The complete warnings are in the log") {
		t.Error("the page does not say that names are left out")
	}

	same := func(text string) string { return text }
	if text, cut := fitWarning(same, strings.Repeat("ж", maxRestoreMessage)); cut || strings.Contains(text, "…") {
		t.Errorf("cut without a need: %q", text)
	}
	for _, long := range []string{strings.Repeat("ж", 300), lead + strings.Repeat("n", 100), lead + strings.Repeat("n", 100) + ", b"} {
		if text, cut := fitWarning(same, long); !cut || !strings.HasSuffix(text, "…") || len([]rune(text)) != maxRestoreMessage {
			t.Errorf("not marked as cut: %q", text)
		}
	}
}

const standbyRows = `{"ok":true,"domains":[
 {"domain":"shop.example.org","active":{"issuer":"Example CA","not_after":"2027-01-01"},"pinned":"other-ca","has_usable_standby":true,
  "standbys":[{"slot":"other-ca","usable":true,"in_service":false},{"slot":"spare","usable":true,"in_service":false}]},
 {"domain":"served.example.org","active":{},"pinned":"other-ca","standbys":[{"slot":"other-ca","usable":true,"in_service":true}]},
 {"domain":"gone.example.org","active":{},"not_deployed":true,"pinned":"other-ca","standbys":[]}]}`

func TestTheStandbyTableOffersWhatIsNotServedYet(t *testing.T) {
	a := certdPanel(t, map[string]string{"standby": standbyRows})
	html := a.certPage(t, httptest.NewRequest(http.MethodGet, "/haproxy/certs", nil)).Body.String()
	offered := map[string]bool{}
	for _, form := range regexp.MustCompile(`(?s)<form.*?</form>`).FindAllString(html, -1) {
		if m := regexp.MustCompile(`(?s)value="(activate_standby|release_standby)".*?name="standby_domain" value="([^"]+)"`).FindStringSubmatch(form); m != nil {
			offered[m[1]+" "+m[2]+slotOf(form)] = true
		}
	}
	for what, want := range map[string]bool{
		"activate_standby shop.example.org other-ca": true, "activate_standby shop.example.org spare": true,
		"activate_standby served.example.org other-ca": false, "release_standby gone.example.org": true,
	} {
		if offered[what] != want {
			t.Errorf("%s offered: %v", what, offered[what])
		}
	}
	if strings.Count(html, "No certificate is deployed") != 1 {
		t.Error("a held name without a certificate is not marked")
	}
}

func slotOf(form string) string {
	if m := regexp.MustCompile(`name="standby_slot" value="([^"]+)"`).FindStringSubmatch(form); m != nil {
		return " " + m[1]
	}
	return ""
}

func TestStoringAStandbyTellsWhenItIsNotServed(t *testing.T) {
	const notServed, trashed = "Still on the previous certificate: shop.example.org.", "moved to the trash"
	for _, tc := range []struct {
		domain, path, answer string
		want, unwanted       []string
	}{
		{"shop.example.org", "standby/store", `{"ok":true,"replaced":true,"not_in_service":true}`, []string{notServed, trashed}, nil},
		{"shop.example.org", "standby/store", `{"ok":true,"replaced":false,"not_in_service":false}`, []string{"kept for: shop.example.org."}, []string{notServed, trashed}},
		{"*", "standby/store-all", `{"ok":true,"domains":["a.example.org","shop.example.org"],"not_in_service":["shop.example.org"]}`,
			[]string{"kept for: a.example.org, shop.example.org.", notServed}, []string{trashed}},
	} {
		a := certdPanel(t, map[string]string{tc.path: tc.answer})
		html := a.certPage(t, upload(t, "/haproxy/certs", "standby_cert", map[string]string{"action": "store_standby", "standby_domain": tc.domain, "standby_slot": "other-ca"})).Body.String()
		for _, want := range tc.want {
			if !strings.Contains(html, want) {
				t.Errorf("%s: the page does not say %q", tc.answer, want)
			}
		}
		for _, text := range tc.unwanted {
			if strings.Contains(html, text) {
				t.Errorf("%s: the page says %q", tc.answer, text)
			}
		}
	}
	a := certdPanel(t, map[string]string{"standby/adopt": `{"ok":true,"slot":"imported-2","domains":["shop.example.org"]}`})
	html := a.certPage(t, upload(t, "/haproxy/certs", "unused", map[string]string{"action": "adopt_standby", "standby_domain": "b.example.org", "standby_slot": "imported"})).Body.String()
	if !strings.Contains(html, "imported-2") {
		t.Error("the page names the wrong slot")
	}
}
