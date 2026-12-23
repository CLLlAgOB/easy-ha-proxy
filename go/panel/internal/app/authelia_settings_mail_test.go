package app

import (
	"testing"

	"easy-ha-proxy/panel/shared/pycompat"
)

// The agent rejects template syntax in every mail value; the panel must
// reject it too, so the operator gets an immediate error instead of a
// socket round-trip (defense in depth for the mail Jinja injection).
func TestMailSettingsRejectTemplateSyntax(t *testing.T) {
	base := map[string]any{
		"host": "smtp.example.com", "mode": "relay", "password": "", "password_action": "keep",
		"port": int64(587), "recipient": "admin@example.com", "sender": "authelia@example.com",
		"subject": "Security notification", "timeout": "10s", "tls_mode": "starttls",
		"tls_skip_verify": false, "username": "user",
	}
	payload := func() *pycompat.Map {
		p := pycompat.NewMap()
		for k, v := range base {
			p.Set(k, v)
		}
		return p
	}
	for _, field := range []string{"subject", "username", "sender", "recipient", "host"} {
		p := payload()
		p.Set(field, "{{ lookup('pipe','id') }}")
		if _, err := validateMailSettingsPayload(p); err == nil {
			t.Errorf("%s accepted template syntax", field)
		}
	}
	p := payload()
	p.Set("password_action", "replace")
	p.Set("password", "{{7*7}}")
	if _, err := validateMailSettingsPayload(p); err == nil {
		t.Error("password accepted template syntax")
	}
	if _, err := validateMailSettingsPayload(payload()); err != nil {
		t.Fatalf("plain payload rejected: %v", err)
	}
}
