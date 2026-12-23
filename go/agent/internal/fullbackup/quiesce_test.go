package fullbackup

import "testing"

// The quiesce must find the Authelia container whatever registry mirror or
// digest pin the stack uses, or a custom image skips the backup pause.
func TestAutheliaImageMatchesMirrorsAndDigests(t *testing.T) {
	for _, ref := range []string{
		"authelia/authelia:4.39.28",
		"authelia/authelia",
		"authelia/authelia@sha256:abc123",
		"ghcr.io/authelia/authelia:4.39.28",
		"mirror.example.com:5000/authelia/authelia:latest",
		"mirror.example.com:5000/authelia/authelia@sha256:abc123",
		"localhost/authelia/authelia:4.39",
		"registry:5000/authelia/authelia",
	} {
		if !autheliaImage(ref) {
			t.Errorf("autheliaImage(%q) = false, want true", ref)
		}
	}
	for _, ref := range []string{
		"authelia/authelia-fake:4.39",
		"evil/authelia/authelia:4.39",
		"nginx:latest",
		"authelia:latest",
		"ghcr.io/other/authelia:1",
		"",
	} {
		if autheliaImage(ref) {
			t.Errorf("autheliaImage(%q) = true, want false", ref)
		}
	}
}
