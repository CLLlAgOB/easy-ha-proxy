package fullbackup

import (
	"reflect"
	"strings"
	"testing"
)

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

// The stack's Compose file moved out of /opt/authelia, and containers started
// before that keep the label of the former directory. Either way a container
// with a name of its own has to be paused.
func TestTheQuiesceFindsTheStackByItsProject(t *testing.T) {
	swap(t, &authStackPath, t.TempDir())
	swap(t, &which, func(name string) bool { return name == "docker" })
	var paused []string
	swap(t, &runCommand, func(argv []string, _ runOptions) (runResult, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "docker ps") && strings.Contains(line, "label=com.docker.compose.project=authelia "):
			return runResult{Stdout: "sign-in authelia/authelia:4.39.28\nauthelia-redis redis:8\n"}, nil
		case strings.HasPrefix(line, "docker inspect"):
			return runResult{Stdout: "true false false\n"}, nil
		case strings.HasPrefix(line, "docker pause"):
			paused = append(paused, argv[2])
		}
		return runResult{}, nil
	})
	q := &quiesce{enabled: true}
	if err := q.enter(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"haproxy-admin", "authelia", "authelia-redis", "mail_relay", "sign-in"}; !reflect.DeepEqual(paused, want) {
		t.Fatalf("paused %v, want %v", paused, want)
	}
}
