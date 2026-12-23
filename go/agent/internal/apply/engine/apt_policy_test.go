package engine

import (
	"os"
	"strings"
	"testing"
)

// A crash of an older agent left "#!/bin/sh\nexit 101\n" behind, blocking
// every service start forever. The install must recognise and replace it.
func TestAptInstallReplacesLegacyPolicyRcD(t *testing.T) {
	f := newFake(t)
	f.write(t, "/usr/sbin/policy-rc.d", "#!/bin/sh\nexit 101\n", 0o755)
	apt := &AptInstall{Names: []string{"socat"}, PolicyRcD: 101}
	c := check(t, f.System, apt)
	if err := apt.Apply(f.System, c); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "EHP_APT_SUPPRESS_SERVICE_START=1") || !strings.Contains(joined, "apt-get install") {
		t.Fatalf("install ran without service-start suppression: %v", f.calls)
	}
	if _, err := os.Lstat(f.Path("/usr/sbin/policy-rc.d")); !os.IsNotExist(err) {
		t.Fatalf("the suppressor must be removed after the install: %v", err)
	}
}

// An administrator's own policy-rc.d is neither replaced nor silently
// ignored: the install refuses rather than run without suppression.
func TestAptInstallRefusesForeignPolicyRcD(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"short", "#!/bin/sh\n# kept by the administrator\nexit 0\n"},
		{"long", "#!/bin/sh\n# " + strings.Repeat("custom administrator policy ", 5) + "\nexit 0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.write(t, "/usr/sbin/policy-rc.d", tc.content, 0o755)
			apt := &AptInstall{Names: []string{"socat"}, PolicyRcD: 101}
			c := check(t, f.System, apt)
			err := apt.Apply(f.System, c)
			if err == nil || !strings.Contains(err.Error(), "unexpected content") {
				t.Fatalf("a foreign policy-rc.d must fail closed with unexpected content: %v", err)
			}
			if _, err := os.Lstat(f.Path("/usr/sbin/policy-rc.d")); err != nil {
				t.Fatalf("the foreign file must stay untouched: %v", err)
			}
			for _, call := range f.calls {
				if strings.Contains(call, "apt-get install") {
					t.Fatalf("packages were installed despite the foreign file: %v", f.calls)
				}
			}
		})
	}
}
