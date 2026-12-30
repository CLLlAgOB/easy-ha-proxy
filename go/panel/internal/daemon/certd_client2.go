package daemon

// The rest of certd_client.py: standby certificates, authorities, material
// import, the certificate list and deletions.

import (
	"bytes"
	"easy-ha-proxy/panel/shared/pycompat"
	"fmt"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

// certdSimple is the "try: post; data = response.json() except: request
// failed" pattern most certd_client functions share.
func (clients Clients) certdSimple(path string, payload any, timeout time.Duration) *pycompat.Map {
	resp, err := clients.certdPostJSON(path, payload, timeout)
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

func (clients Clients) certdMultipart(path string, fields [][2]string, fileField, filename, fileType string, data []byte, timeout time.Duration) *pycompat.Map {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, kv := range fields {
		_ = w.WriteField(kv[0], kv[1])
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": fileField, "filename": filename}))
	h.Set("Content-Type", fileType)
	part, _ := w.CreatePart(h)
	_, _ = part.Write(data)
	_ = w.Close()
	resp, err := clients.certdPost(path, buf.Bytes(), w.FormDataContentType(), timeout)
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

func ts(s string) string { return strings.TrimSpace(s) }

func (clients Clients) CertdStandbyList() *pycompat.Map {
	return clients.certdSimple("/certs/standby", pyyaml.NewMap(), 30*time.Second)
}
func (clients Clients) CertdStandbyStore(domain, slot, pem, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/store", pycompat.NewMap("domain", ts(domain), "slot", ts(slot), "pem", pem, "actor", actor), 60*time.Second)
}
func (clients Clients) CertdStandbyAdopt(domain, slot, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/adopt", pycompat.NewMap("domain", ts(domain), "slot", ts(slot), "actor", actor), 60*time.Second)
}
func (clients Clients) CertdStandbyStoreAll(slot, pem, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/store-all", pycompat.NewMap("slot", ts(slot), "pem", pem, "actor", actor), 120*time.Second)
}
func (clients Clients) CertdStandbyActivate(domain, slot string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/activate", pycompat.NewMap("domain", ts(domain), "slot", ts(slot)), 60*time.Second)
}
func (clients Clients) CertdReleaseToLE(domain string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/release", pycompat.NewMap("domain", ts(domain)), 60*time.Second)
}
func (clients Clients) CertdStandbyDelete(domain, slot, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/standby/delete", pycompat.NewMap("domain", ts(domain), "slot", ts(slot), "actor", actor), 30*time.Second)
}
func (clients Clients) CertdEnsureInternalCA() *pycompat.Map {
	return clients.certdSimple("/certs/ca/internal/ensure", pyyaml.NewMap(), 120*time.Second)
}
func (clients Clients) CertdRotateInternalCA(confirmation string) *pycompat.Map {
	return clients.certdSimple("/certs/ca/internal/rotate", pycompat.NewMap("confirmation", ts(confirmation)), 180*time.Second)
}
func (clients Clients) CertdDeleteInternalCA(confirmation, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/ca/internal/delete", pycompat.NewMap("confirmation", ts(confirmation), "actor", actor), 30*time.Second)
}
func (clients Clients) CertdUploadExternalCA(name string, pem []byte, filename string) *pycompat.Map {
	if filename == "" {
		filename = "ca.pem"
	}
	return clients.certdMultipart("/certs/ca/upload", [][2]string{{"name", ts(name)}}, "ca_file", filename, "application/x-pem-file", pem, 60*time.Second)
}
func (clients Clients) CertdMaterial(action string, payload []byte, filename, password, name, domain string, replace bool) *pycompat.Map {
	if filename == "" {
		filename = "upload.pem"
	}
	fields := [][2]string{{"password", password}, {"name", name}, {"domain", domain}}
	if replace {
		fields = append(fields, [2]string{"replace", "true"})
	}
	return clients.certdMultipart("/certs/"+action, fields, "file", filename, "application/octet-stream", payload, 60*time.Second)
}
func (clients Clients) CertdExportCA(caID string) *pycompat.Map {
	return clients.certdSimple("/certs/ca/export", pycompat.NewMap("ca_id", caID), 10*time.Second)
}
func (clients Clients) CertdDeleteExternalCA(caID, actor string) *pycompat.Map {
	return clients.certdSimple("/certs/ca/delete-external", pycompat.NewMap("ca_id", caID, "actor", actor), 10*time.Second)
}
func (clients Clients) CertdSetClientAuthCAs(ids []any) *pycompat.Map {
	return clients.certdSimple("/certs/ca/client-auth", pycompat.NewMap("ids", ids), 30*time.Second)
}
func (clients Clients) CertdSetRevoked(fps []any) *pycompat.Map {
	return clients.certdSimple("/certs/ca/revoked", pycompat.NewMap("fingerprints", fps), 30*time.Second)
}

func emptyCertList(err string) *pycompat.Map {
	return pycompat.NewMap("ok", false, "error", err, "haproxy", []any{}, "letsencrypt", []any{},
		"certificate_authorities", pycompat.NewMap("internal", nil, "external", []any{}))
}

// CertdListAll is list_all_certs.
func (clients Clients) CertdListAll() *pycompat.Map {
	client := unixSocketClient(clients.certdSocket, 5*time.Second)
	resp, err := client.Get(certdBaseURL("/certs/list"))
	if err != nil {
		return emptyCertList("haproxy-certd unreachable: " + FormatOSError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return emptyCertList(fmt.Sprintf("haproxy-certd HTTP %d", resp.StatusCode))
	}
	raw, err := ReadBoundedBody(resp, MaxResponseBytes)
	if err != nil {
		return emptyCertList("haproxy-certd incomplete or oversized response")
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return emptyCertList("haproxy-certd non-JSON response")
	}
	data, ok := pycompat.AsMap(v)
	if !ok {
		return emptyCertList("unexpected JSON from certd: " + pycompat.Repr(v))
	}
	for _, kv := range []struct {
		k string
		v any
	}{{"haproxy", []any{}}, {"letsencrypt", []any{}}, {"certificate_authorities", pycompat.NewMap("internal", nil, "external", []any{})}, {"ok", true}} {
		if _, has := data.Get(kv.k); !has {
			data.Set(kv.k, kv.v)
		}
	}
	return data
}

func (clients Clients) certdDeleteStyle(path string, payload *pycompat.Map, timeout time.Duration) *pycompat.Map {
	resp, err := clients.certdPostJSON(path, payload, timeout)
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
	if _, has := m.Get("ok"); !has {
		m.Set("ok", false)
	}
	return m
}

// CertdDeleteHAProxy is delete_haproxy_cert.
func (clients Clients) CertdDeleteHAProxy(path, actor string) *pycompat.Map {
	path = ts(path)
	if path == "" {
		return pycompat.NewMap("ok", false, "error", "empty path")
	}
	return clients.certdDeleteStyle("/certs/delete-haproxy", pycompat.NewMap("path", path, "actor", actor), 10*time.Second)
}

// CertdDeleteLE is delete_le_cert.
func (clients Clients) CertdDeleteLE(lineage, actor string) *pycompat.Map {
	lineage = ts(lineage)
	if lineage == "" {
		return pycompat.NewMap("ok", false, "error", "empty lineage")
	}
	return clients.certdDeleteStyle("/certs/delete-le", pycompat.NewMap("lineage", lineage, "actor", actor), 60*time.Second)
}
