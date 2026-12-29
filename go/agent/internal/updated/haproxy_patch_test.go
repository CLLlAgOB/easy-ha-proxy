package updated

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A failed controlled HAProxy update prints its reason last, on stderr; the
// job log must carry it even when it lands after the last periodic publish.
func TestHAProxyPatchFailureReturnsTheToolOutput(t *testing.T) {
	d := newTestDaemon(t)
	if err := os.MkdirAll(filepath.Dir(d.Opts.HAProxyUpdateState), 0o700); err != nil {
		t.Fatal(err)
	}
	originalAgent := agentBinary
	agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
	t.Cleanup(func() { agentBinary = originalAgent })
	script := `#!/bin/sh
test "$1" = haproxy-migrate && test "$2" = patch || exit 2
for arg; do test "$arg" = --reinstall && reinstall=1; done
test -n "$reinstall" || exit 3
echo "EHP-PROGRESS phase=prepare"
printf '{"id":"2df6ba21bafee12cb8ae3d7a5d382aaa","kind":"patch","phase":"prepared","updated_at":2}\n' > '` + d.Opts.HAProxyUpdateState + `'
echo '{"error":"Anonymous access to the administration UI changed","phase":"prepared"}' >&2
exit 1
`
	if err := os.WriteFile(agentBinary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	job, err := d.newJob("apply", map[string]any{"components": []any{"haproxy"}})
	if err != nil {
		t.Fatal(err)
	}
	plan := planWith(map[string]any{"id": "haproxy", "state": "available", "actionable": true,
		"available_version": "3.4.9-0+ha34+ubuntu24.04u1", "details": map[string]any{"needs_reload": true}})

	result, output, err := d.applyHAProxyPatch(job["id"].(string), plan, "=== Applying component: haproxy ===", nil)
	var ue *Error
	if result != nil || !errors.As(err, &ue) || ue.Code != "verification_failed" {
		t.Fatalf("result=%v err=%v", result, err)
	}
	if !strings.Contains(output, "Anonymous access to the administration UI changed") {
		t.Fatalf("the reason is missing from the returned output: %q", output)
	}

	d.finishFailed(job["id"].(string), err, output, false)
	stored, _ := d.loadJob(job["id"].(string), true)
	logText, _ := stored["output"].(map[string]any)["log"].(string)
	if !strings.Contains(logText, "Anonymous access to the administration UI changed") {
		t.Fatalf("the job log lost the reason: %q", logText)
	}
}

// Saving the installed package is a precaution: a slow or closed route to it
// must not cost the gateway every other update.
func TestTheCheckGoesOnWithoutTheRollbackPackage(t *testing.T) {
	d := newTestDaemon(t)
	originalAgent, originalTimeout := agentBinary, keepPackageTimeout
	agentBinary, keepPackageTimeout = filepath.Join(d.Opts.ConfigDir, "test-agent"), 1
	t.Cleanup(func() { agentBinary, keepPackageTimeout = originalAgent, originalTimeout })
	for _, end := range []string{"exit 1", "exec sleep 30"} {
		asked := filepath.Join(t.TempDir(), "asked")
		script := "#!/bin/sh\ntest \"$1:$2\" = haproxy-migrate:keep-package || exit 0\ntouch '" + asked + "'\n" + end + "\n"
		if err := os.WriteFile(agentBinary, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		job, err := d.newJob("check", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.refreshAptMetadata(job["id"].(string)); err != nil {
			t.Fatalf("%s: %v", end, err)
		}
		if _, err := os.Stat(asked); err != nil {
			t.Fatal("the package was not asked for")
		}
	}
}
