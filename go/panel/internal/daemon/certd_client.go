package daemon

// Port of certd_client.py: the client of haproxy-certd (HTTP on its Unix socket).

import (
	"bytes"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"encoding/base64"
	"fmt"
	"log"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

// CertdUnavailable is certd_client.CertdUnavailable.
type CertdUnavailable struct{ Msg string }

func (e *CertdUnavailable) Error() string { return e.Msg }

type certdResponse struct {
	status int
	body   []byte
	url    string
}

func (r *certdResponse) json() (any, bool) {
	v, err := pyyaml.JSONLoads(r.body)
	return v, err == nil
}

func (r *certdResponse) text200() string {
	return pycompat.TruncateRunes(strings.ToValidUTF8(string(r.body), "�"), 200)
}

func certdBaseURL(path string) string { return "http://localhost/api/v1" + path }

func (clients Clients) certdDisplayURL(path string) string {
	return "http+unix://" + pyQuotePlus(clients.certdSocket) + "/api/v1" + path
}

func pyQuotePlus(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("_.-~", c) >= 0:
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (clients Clients) certdPost(path string, body []byte, contentType string, timeout time.Duration) (*certdResponse, error) {
	client := unixSocketClient(clients.certdSocket, timeout)
	req, err := http.NewRequest("POST", certdBaseURL(path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, &OSError{FormatOSError(err)}
	}
	defer resp.Body.Close()
	raw, err := ReadBoundedBody(resp, MaxResponseBytes)
	if err != nil {
		return nil, &OSError{FormatOSError(err)}
	}
	return &certdResponse{status: resp.StatusCode, body: raw, url: clients.certdDisplayURL(path)}, nil
}

func (clients Clients) certdPostJSON(path string, payload any, timeout time.Duration) (*certdResponse, error) {
	text, err := pycompat.PyJSON(payload, pycompat.JSONOpts{EnsureASCII: true})
	if err != nil {
		return nil, err
	}
	return clients.certdPost(path, []byte(text), "application/json", timeout)
}

// certdSection is _dns_request / _delivery_request.
func (clients Clients) certdSection(path string, payload any, timeout time.Duration) (*pycompat.Map, error) {
	resp, err := clients.certdPostJSON("/certs/"+path, payload, timeout)
	if err != nil {
		log.Printf("haproxy-certd unreachable (%s): %v", clients.certdDisplayURL("/certs/"+path), err)
		return nil, &CertdUnavailable{err.Error()}
	}
	v, ok := resp.json()
	if !ok {
		return nil, &CertdUnavailable{"certd returned a non-JSON response"}
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &CertdUnavailable{"certd returned an unexpected payload"}
	}
	return m, nil
}

// CertdDNS is _dns_request (timeout 70 s by default).
func (clients Clients) CertdDNS(path string, payload *pycompat.Map) (*pycompat.Map, error) {
	return clients.certdSection(path, payload, 70*time.Second)
}

func (clients Clients) CertdDNSWithTimeout(path string, payload *pycompat.Map, timeout time.Duration) (*pycompat.Map, error) {
	return clients.certdSection(path, payload, timeout)
}

// CertdDelivery is _delivery_request.
func (clients Clients) CertdDelivery(path string, payload *pycompat.Map) (*pycompat.Map, error) {
	timeout := 70 * time.Second
	if strings.HasSuffix(path, "test") {
		timeout = 200 * time.Second
	}
	return clients.certdSection(path, payload, timeout)
}

// CertdSetRenewalPauses is set_renewal_pauses.
func (clients Clients) CertdSetRenewalPauses(domains []string) (*pycompat.Map, error) {
	resp, err := clients.certdPostJSON("/certs/renewal-pauses", pycompat.NewMap("domains", pycompat.StrList(domains...)), 30*time.Second)
	if err != nil {
		return nil, &CertdUnavailable{err.Error()}
	}
	if resp.status == 404 {
		return pycompat.NewMap("ok", false, "error", "certd does not support renewal pauses yet"), nil
	}
	v, ok := resp.json()
	if !ok {
		return nil, &CertdUnavailable{"certd returned a non-JSON response"}
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &CertdUnavailable{"certd returned an unexpected payload"}
	}
	return m, nil
}

// CertdStatusForDomains is get_certs_status_for_domains.
func (clients Clients) CertdStatusForDomains(domains []string) *pycompat.Map {
	items, err := clients.CertdStatuses(domains)
	if err != nil {
		return pyyaml.NewMap()
	}
	return items
}

// CertdStatuses is CertdStatusForDomains for a caller that must know whether
// certd answered.
func (clients Clients) CertdStatuses(domains []string) (*pycompat.Map, error) {
	set := map[string]bool{}
	for _, d := range domains {
		if d != "" {
			set[strings.TrimSpace(d)] = true
		}
	}
	uniq := slices.Sorted(maps.Keys(set))
	if len(uniq) == 0 {
		return pyyaml.NewMap(), nil
	}
	resp, err := clients.certdPostJSON("/certs/status", pycompat.NewMap("domains", pycompat.StrList(uniq...)), 2*time.Second)
	if err != nil {
		return nil, err
	}
	v, ok := resp.json()
	if resp.status >= 400 || !ok {
		return nil, &CertdUnavailable{fmt.Sprintf("certd answered HTTP %d", resp.status)}
	}
	items, ok := pycompat.AsMap(pycompat.OrValue(pycompat.Get(v, "items"), pyyaml.NewMap()))
	if !ok {
		return nil, &CertdUnavailable{"certd returned an unexpected payload"}
	}
	return items, nil
}

// CertdStatusForDomain is get_cert_status_for_domain.
func (clients Clients) CertdStatusForDomain(domain string) *pycompat.Map {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return pyyaml.NewMap()
	}
	if m, ok := pycompat.AsMap(clients.CertdStatusForDomains([]string{domain}).Value(domain)); ok {
		return m
	}
	return pyyaml.NewMap()
}

func capLines(lines []string) []string {
	if len(lines) > 20 {
		return append(append([]string{}, lines[:20]...), "... (truncated)")
	}
	return lines
}

// normalizeCertIssueResponse is _normalize_cert_issue_response.
func normalizeCertIssueResponse(data *pycompat.Map) *pycompat.Map {
	res := pycompat.CopyMap(data)
	ok := jinja.Truthy(res.Value("ok"))
	res.Set("ok", ok)
	if _, has := res.Get("status"); !has {
		if ok {
			res.Set("status", "OK")
		} else {
			res.Set("status", "ERROR")
		}
	}
	if jinja.Truthy(res.Value("message")) {
		return res
	}
	if jinja.Truthy(res.Value("error")) {
		res.Set("message", jinja.Str(res.Value("error")))
		return res
	}
	var details, generic []string
	results, _ := pycompat.AsList(pycompat.OrValue(res.Value("results"), []any{}))
	for _, e := range results {
		entry, ok := pycompat.AsMap(e)
		if !ok {
			continue
		}
		rc := entry.Value("rc")
		if rc == nil {
			continue
		}
		lineage := pycompat.StrOrEmpty(entry.Value("lineage"))
		combined := strings.TrimSpace(pycompat.StrOrEmpty(entry.Value("stderr")) + "\n" + pycompat.StrOrEmpty(entry.Value("stdout")))
		header := "[" + pycompat.OrStr(pycompat.OrValue(pycompat.NoneIfEmpty(lineage), "certbot")) + "]"
		if combined == "" {
			generic = append(generic, fmt.Sprintf("%s exit code %s (no output).", header, jinja.Str(rc)))
			continue
		}
		lines := pycompat.SplitLines(combined)
		var dl, hl []string
		for _, ln := range lines {
			s := strings.TrimSpace(ln)
			if strings.HasPrefix(s, "Detail:") {
				dl = append(dl, s)
			} else if strings.HasPrefix(s, "Hint:") {
				hl = append(hl, s)
			}
		}
		if len(dl) > 0 || len(hl) > 0 {
			details = append(details, strings.Join(append(append([]string{header}, dl...), hl...), "\n"))
		}
		generic = append(generic, fmt.Sprintf("%s exit code %s\n", header, jinja.Str(rc))+strings.Join(capLines(lines), "\n"))
	}
	if prc := res.Value("pem_rc"); prc != nil && !pycompat.Equal(prc, int64(0)) {
		perr := strings.TrimSpace(pycompat.StrOrEmpty(pycompat.OrValue(res.Value("pem_stderr"), res.Value("pem_stdout"))))
		header := "[haproxy-pems-reload]"
		if perr != "" {
			generic = append(generic, fmt.Sprintf("%s exit code %s\n", header, jinja.Str(prc))+strings.Join(capLines(pycompat.SplitLines(perr)), "\n"))
		} else {
			generic = append(generic, fmt.Sprintf("%s exit code %s (no output).", header, jinja.Str(prc)))
		}
	}
	var parts []string
	if len(details) > 0 {
		parts = append(parts, "ACME rejection reason:\n"+strings.Join(details, "\n\n"))
	}
	if len(generic) > 0 {
		if len(details) > 0 {
			parts = append(parts, "\n--- Full certbot output ---\n")
		}
		parts = append(parts, strings.Join(generic, "\n\n"))
	}
	if len(parts) == 0 {
		if ok {
			res.Set("message", "Request completed successfully with no errors.")
		} else {
			res.Set("message", "The request failed, but certd returned no details. Check the haproxy-certd service log.")
		}
	} else {
		res.Set("message", strings.Join(parts, "\n"))
	}
	return res
}

// certdIssueStyle posts JSON and normalizes the answer like issue/backup/restore.
func (clients Clients) certdIssueStyle(path string, payload any, timeout time.Duration) *pycompat.Map {
	resp, err := clients.certdPostJSON(path, payload, timeout)
	if err != nil {
		return normalizeCertIssueResponse(pycompat.NewMap("ok", false, "error", "haproxy-certd unreachable: "+err.Error()))
	}
	v, ok := resp.json()
	if !ok {
		return normalizeCertIssueResponse(pycompat.NewMap("ok", false, "error", fmt.Sprintf("haproxy-certd non-JSON response (HTTP %d) from %s: %s", resp.status, resp.url, resp.text200())))
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		m = pycompat.NewMap("ok", false, "error", "unexpected JSON from certd: "+pycompat.Repr(v))
	}
	return normalizeCertIssueResponse(m)
}

// CertdIssue is issue_cert_for_domain.
func (clients Clients) CertdIssue(domain string, altNames []any, keyTypes any, dnsProfile string, dnsPropagation any) *pycompat.Map {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return normalizeCertIssueResponse(pycompat.NewMap("ok", false, "error", "domain is empty"))
	}
	alts := []any{}
	for _, a := range altNames {
		if jinja.Truthy(a) {
			alts = append(alts, pycompat.Strip(a))
		}
	}
	payload := pycompat.NewMap("domain", domain, "alt_names", alts, "key_types", pycompat.OrValue(keyTypes, []any{}))
	if dnsProfile != "" {
		payload.Set("dns_profile", strings.ToLower(strings.TrimSpace(dnsProfile)))
		if dnsPropagation != nil {
			payload.Set("dns_propagation", dnsPropagation)
		}
	}
	return clients.certdIssueStyle("/certs/issue", payload, 600*time.Second)
}

// CertdIssueInternal is issue_internal_cert_for_domain.
func (clients Clients) CertdIssueInternal(domain string, altNames []any) *pycompat.Map {
	alts := []any{}
	for _, a := range altNames {
		if jinja.Truthy(a) {
			alts = append(alts, pycompat.Strip(a))
		}
	}
	resp, err := clients.certdPostJSON("/certs/ca/internal/issue", pycompat.NewMap("domain", strings.TrimSpace(domain), "alt_names", alts), 120*time.Second)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", "haproxy-certd request failed: "+err.Error())
	}
	v, ok := resp.json()
	if !ok {
		return pycompat.NewMap("ok", false, "error", "haproxy-certd request failed: Expecting value: line 1 column 1 (char 0)")
	}
	if m, ok := pycompat.AsMap(v); ok {
		return m
	}
	return pycompat.NewMap("ok", false, "error", "unexpected response from haproxy-certd")
}

// CertdBackup is backup_certs.
func (clients Clients) CertdBackup() *pycompat.Map {
	return clients.certdIssueStyle("/certs/backup", pyyaml.NewMap(), 600*time.Second)
}

// CertdRestore is restore_certs_from_archive.
func (clients Clients) CertdRestore(archive []byte) *pycompat.Map {
	if len(archive) == 0 {
		return normalizeCertIssueResponse(pycompat.NewMap("ok", false, "error", "archive_bytes is empty"))
	}
	return clients.certdIssueStyle("/certs/restore", pycompat.NewMap("archive_b64", base64.StdEncoding.EncodeToString(archive)), 600*time.Second)
}

// CertdUpload is upload_cert_for_site.
func (clients Clients) CertdUpload(siteName, domain string, pem []byte, filename, externalCAID string) *pycompat.Map {
	if filename == "" {
		filename = "cert.pem"
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, kv := range [][2]string{{"site_name", strings.TrimSpace(siteName)}, {"domain", strings.TrimSpace(domain)}, {"external_ca_id", strings.TrimSpace(externalCAID)}} {
		_ = w.WriteField(kv[0], kv[1])
	}
	h := make(textproto.MIMEHeader)
	// The uploaded file's own name: quoted and escaped, as certd_client2 does.
	h.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": "cert_file", "filename": filename}))
	h.Set("Content-Type", "application/x-pem-file")
	part, err := w.CreatePart(h)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", "could not prepare the certificate upload: "+err.Error())
	}
	_, _ = part.Write(pem)
	_ = w.Close()
	resp, err := clients.certdPost("/certs/upload", buf.Bytes(), w.FormDataContentType(), 60*time.Second)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", "haproxy-certd unreachable: "+err.Error())
	}
	v, ok := resp.json()
	if !ok {
		return pycompat.NewMap("ok", false, "error", fmt.Sprintf("haproxy-certd non-JSON response (HTTP %d) from %s: %s", resp.status, resp.url, resp.text200()))
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return pycompat.NewMap("ok", false, "error", "unexpected JSON from certd: "+pycompat.Repr(v))
	}
	res := pycompat.CopyMap(m)
	ok = jinja.Truthy(res.Value("ok"))
	res.Set("ok", ok)
	if !ok && !jinja.Truthy(res.Value("message")) {
		if jinja.Truthy(res.Value("error")) {
			res.Set("message", jinja.Str(res.Value("error")))
		} else {
			res.Set("message", "Certificate upload failed through haproxy-certd")
		}
	}
	return res
}
