package app

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"strings"
	"testing"
)

func TestItsDumpsLoadsHMACSHA256(t *testing.T) {
	secret := []byte("unit-test-secret")
	payload := pycompat.NewMap("revision", "abc", "user", "admin")

	token := itsDumps(secret, aclSalt, payload)
	// HMAC-SHA256 base64url raw encoding is 43 characters (32 bytes), not 27 (SHA-1).
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(parts[1]) != 43 {
		t.Fatalf("expected 43-char HMAC-SHA256 signature, got %q", token)
	}

	got, ok := itsLoads(secret, aclSalt, token)
	if !ok {
		t.Fatal("itsLoads rejected valid token")
	}
	m, ok := pycompat.AsMap(got)
	if !ok || m.Value("revision") != "abc" || m.Value("user") != "admin" {
		t.Fatalf("unexpected decoded payload: %#v", got)
	}

	if _, ok := itsLoads([]byte("wrong-secret"), aclSalt, token); ok {
		t.Fatal("accepted token signed with wrong secret")
	}
	if _, ok := itsLoads(secret, "other-salt", token); ok {
		t.Fatal("accepted token signed with wrong salt")
	}
	if _, ok := itsLoads(secret, aclSalt, parts[0]+"x."+parts[1]); ok {
		t.Fatal("accepted tampered payload")
	}
}
