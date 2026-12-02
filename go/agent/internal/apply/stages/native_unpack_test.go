package stages

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func writeNativeBundle(t *testing.T, path, revision string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"sbin/easy-ha-proxy-agent": "#!/bin/sh\necho " + revision + "\n",
		"sbin/guardd-core":         "#!/bin/sh\nexit 0\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// A tarball bundle is unpacked when it changed, not on every run (which
// showed every update and plan as changed), and image.json then names the
// staged revision for the updates page.
func TestTheTarballBundleIsUnpackedOnlyWhenItChanged(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar")
	}
	root := t.TempDir()
	stage := "/var/lib/easy-ha-proxy/native-staging"
	bundle := stage + "/easy-ha-proxy-native-linux-amd64.tar.gz"
	sys := &engine.System{Root: root, Exec: func(name string, args ...string) (string, int, error) {
		out, err := exec.Command(name, args...).Output()
		if exitErr, ok := err.(*exec.ExitError); ok {
			return string(out), exitErr.ExitCode(), nil
		}
		return string(out), 0, err
	}}
	unpack := unpackNativeBundle(stage, bundle, "local")
	first := strings.Repeat("a", 40)
	writeNativeBundle(t, sys.Path(bundle), first)
	// An earlier OCI delivery left its own metadata.
	os.WriteFile(sys.Path(stage+"/image.json"), []byte(`{"image": "oci", "digest": "sha256:old", "revision": "`+strings.Repeat("0", 40)+`"}`), 0o644)

	apply := func(want bool) {
		t.Helper()
		change, err := unpack.Check(sys)
		if err != nil {
			t.Fatal(err)
		}
		if change.Needed != want {
			t.Fatalf("needed %v, want %v (%s)", change.Needed, want, change.Summary)
		}
		if change.Needed {
			if err := unpack.Apply(sys, change); err != nil {
				t.Fatal(err)
			}
		}
	}
	revision := func() string {
		raw, err := os.ReadFile(sys.Path(stage + "/image.json"))
		if err != nil {
			t.Fatal(err)
		}
		var meta map[string]string
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		return meta["revision"]
	}

	apply(true)
	if revision() != first {
		t.Fatalf("image.json revision %q", revision())
	}
	apply(false) // the same bundle again: nothing to do

	second := strings.Repeat("b", 40)
	writeNativeBundle(t, sys.Path(bundle), second)
	apply(true)
	if revision() != second {
		t.Fatalf("image.json revision %q after a new bundle", revision())
	}

	os.Remove(sys.Path(stage + "/sbin/guardd-core")) // a staged binary went missing
	apply(true)
	apply(false)
}
