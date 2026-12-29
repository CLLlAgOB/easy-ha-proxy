package contract

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// installer/agent-fetch.sh: how a host without an agent gets its first one.
// Run with bash and a stand-in curl and uname on PATH; the "release" is a
// directory the stand-in curl serves from.

const fetchRevision = "0123456789abcdef0123456789abcdef01234567"

var fetchAgent = []byte("#!/bin/sh\necho agent\n")

const fakeCurl = `#!/bin/sh
# Records its arguments; serves -o FILE URL from $RELEASE by the URL's name.
echo "$@" >> "$CALLS"
out="" url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) case "$1" in --proto|--proto-redir|--retry|--connect-timeout|--max-time|--max-filesize|--speed-limit|--speed-time|--write-out|--continue-at) shift ;; esac; shift ;;
    *) url="$1"; shift ;;
  esac
done
file="$RELEASE/${url##*/}"
[ -f "$file" ] || exit 22
cp "$file" "$out"
`

type fetchFixture struct {
	t           *testing.T
	root        string
	bin         string
	release     string
	source      string
	config      string
	calls       string
	destination string
	env         []string
}

func newFetchFixture(t *testing.T) *fetchFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX host")
	}
	for _, tool := range []string{"bash", "tar", "sha256sum", "flock"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	root := t.TempDir()
	f := &fetchFixture{t: t, root: root,
		bin:         filepath.Join(root, "bin"),
		release:     filepath.Join(root, "release"),
		source:      filepath.Join(root, "source"),
		config:      filepath.Join(root, "etc"),
		calls:       filepath.Join(root, "calls"),
		destination: filepath.Join(root, "staging", "bootstrap", "easy-ha-proxy-agent"),
	}
	for _, dir := range []string{f.bin, f.release, f.source, f.config} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"curl": fakeCurl, "uname": "#!/bin/sh\necho x86_64\n"} {
		if err := os.WriteFile(filepath.Join(f.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.writeRevision(fetchRevision)
	return f
}

func (f *fetchFixture) writeRevision(revision string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.source, ".easy-ha-proxy-source-revision"),
		[]byte("revision="+revision+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fetchFixture) publish(binary []byte, checksum string) {
	f.t.Helper()
	name := "easy-ha-proxy-agent-" + fetchRevision + "-linux-amd64"
	if err := os.WriteFile(filepath.Join(f.release, name), binary, 0o644); err != nil {
		f.t.Fatal(err)
	}
	if checksum == "" {
		sum := sha256.Sum256(binary)
		checksum = hex.EncodeToString(sum[:])
	}
	if err := os.WriteFile(filepath.Join(f.release, name+".sha256"),
		[]byte(checksum+"  "+name+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

type fetchResult struct {
	code   int
	stdout string
	stderr string
}

func (f *fetchFixture) fetch() fetchResult {
	f.t.Helper()
	script := `set -euo pipefail; source "` + filepath.Join(repoRoot(f.t), "installer", "agent-fetch.sh") + `"; easy_ha_proxy_fetch_agent "$1" "$2"`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script, "fetch", f.source, f.destination)
	cmd.Env = append([]string{
		"PATH=" + f.bin + ":/usr/bin:/bin",
		"RELEASE=" + f.release,
		"CALLS=" + f.calls,
		"EASY_HA_PROXY_CONFIG_DIR=" + f.config,
		"EASY_HA_PROXY_PROGRESS=1",
	}, f.env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else {
			f.t.Fatal(err)
		}
	}
	return fetchResult{code, stdout.String(), stderr.String()}
}

func (f *fetchFixture) curlCalls() []string {
	f.t.Helper()
	raw, err := os.ReadFile(f.calls)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func (f *fetchFixture) writeBundle(members [][2]string) {
	f.t.Helper()
	bundles := filepath.Join(f.root, "bundles")
	if err := os.MkdirAll(bundles, 0o755); err != nil {
		f.t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m[0], Mode: 0o755, Size: int64(len(m[1]))}); err != nil {
			f.t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m[1])); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundles, "easy-ha-proxy-native-linux-amd64.tar.gz"), buf.Bytes(), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func TestTheAgentOfTheSourceRevisionIsDownloadedAndChecked(t *testing.T) {
	f := newFetchFixture(t)
	f.publish(fetchAgent, "")
	result := f.fetch()
	if result.code != 0 {
		t.Fatalf("rc %d: %s", result.code, result.stderr)
	}
	raw, err := os.ReadFile(f.destination)
	if err != nil || string(raw) != string(fetchAgent) {
		t.Fatalf("the agent was not installed: %v", err)
	}
	fi, _ := os.Stat(f.destination)
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("agent mode %o", fi.Mode().Perm())
	}
	if _, err := os.Lstat(f.destination + ".partial"); !os.IsNotExist(err) {
		t.Fatal("the partial file was left behind")
	}
	base := "https://github.com/CLLlAgOB/easy-ha-proxy/releases/download/agent-builds"
	name := "easy-ha-proxy-agent-" + fetchRevision + "-linux-amd64"
	var urls []string
	for _, call := range f.curlCalls() {
		fields := strings.Fields(call)
		urls = append(urls, fields[len(fields)-1])
	}
	want := []string{base + "/" + name + ".sha256", base + "/" + name}
	if strings.Join(urls, ",") != strings.Join(want, ",") {
		t.Fatalf("curl urls %v", urls)
	}
	mustContain(t, result.stderr, fetchRevision[:12], "fetch stderr")
}

func TestABinaryThatDoesNotMatchItsChecksumIsNotInstalled(t *testing.T) {
	for _, checksum := range []string{strings.Repeat("0", 64), "not-a-checksum"} {
		f := newFetchFixture(t)
		f.publish(fetchAgent, checksum)
		result := f.fetch()
		if result.code != 1 {
			t.Errorf("%s: rc %d, want 1", checksum, result.code)
		}
		mustContain(t, result.stderr, "published SHA-256", checksum)
		if _, err := os.Lstat(f.destination); !os.IsNotExist(err) {
			t.Errorf("%s: the agent was installed", checksum)
		}
	}
}

// Exercise real curl over TLS. The origin closes the first response before
// Content-Length bytes and can be unavailable until the next update job.
func TestAgentDownloadResumesAfterAnInterruptedTransfer(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs real curl")
	}
	for _, tc := range []struct {
		name        string
		unavailable int
		ignoreRange bool
	}{
		{name: "same update"},
		{name: "next update", unavailable: 2},
		{name: "origin ignores range", ignoreRange: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFetchFixture(t)
			if err := os.Remove(filepath.Join(f.bin, "curl")); err != nil {
				t.Fatal(err)
			}
			binary := bytes.Repeat(fetchAgent, 1024)
			sum := sha256.Sum256(binary)
			offset := len(binary) / 3
			name := "easy-ha-proxy-agent-" + fetchRevision + "-linux-amd64"
			var mu sync.Mutex
			var ranges []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + name + ".sha256":
					_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  " + name + "\n"))
				case "/" + name:
					mu.Lock()
					defer mu.Unlock()
					ranges = append(ranges, r.Header.Get("Range"))
					switch {
					case len(ranges) == 1:
						w.Header().Set("Content-Length", strconv.Itoa(len(binary)))
						_, _ = w.Write(binary[:offset])
					case len(ranges) <= 1+tc.unavailable:
						w.WriteHeader(http.StatusServiceUnavailable)
					default:
						if tc.ignoreRange {
							r.Header.Del("Range")
						}
						http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(binary))
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			ca := filepath.Join(f.root, "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
			}), 0o600); err != nil {
				t.Fatal(err)
			}
			f.env = []string{"CURL_CA_BUNDLE=" + ca, "EASY_HA_PROXY_AGENT_RELEASE_URL=" + server.URL}
			result := f.fetch()
			mustContain(t, result.stdout, "EHP-PROGRESS 0/0 Downloading the host agent…", "download phase")
			mustContain(t, result.stdout, "EHP-PROGRESS 0/0 Retrying the host agent download…", "retry phase")
			if tc.unavailable > 0 {
				if result.code == 0 {
					t.Fatal("installed the agent while the origin was unavailable")
				}
				if _, err := os.Lstat(f.destination); !os.IsNotExist(err) {
					t.Fatalf("interrupted agent was published: %v", err)
				}
				partial := filepath.Join(filepath.Dir(f.destination), ".agent-download", "partial")
				if raw, err := os.ReadFile(partial); err != nil || !bytes.Equal(raw, binary[:offset]) {
					t.Fatalf("partial was not saved: %d bytes, %v", len(raw), err)
				}
				result = f.fetch()
			}
			if result.code != 0 {
				t.Fatalf("rc %d: %s", result.code, result.stderr)
			}
			if raw, err := os.ReadFile(f.destination); err != nil || !bytes.Equal(raw, binary) {
				t.Fatalf("verified agent was not installed: %d bytes, %v", len(raw), err)
			}
			want := []string{""}
			for i := 0; i <= tc.unavailable; i++ {
				want = append(want, "bytes="+strconv.Itoa(offset)+"-")
			}
			if tc.ignoreRange {
				want = append(want, "")
			}
			mu.Lock()
			defer mu.Unlock()
			if strings.Join(ranges, ",") != strings.Join(want, ",") {
				t.Fatalf("range requests = %q, want %q", ranges, want)
			}
		})
	}
}

func TestAgentDownloadRetriesTLSConnectErrors(t *testing.T) {
	f := newFetchFixture(t)
	name := "easy-ha-proxy-agent-" + fetchRevision + "-linux-amd64"
	sum := sha256.Sum256(fetchAgent)
	if err := os.WriteFile(filepath.Join(f.release, name), fetchAgent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.release, name+".sha256"), []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sidecarCalls := filepath.Join(f.root, "sidecar-calls")
	artifactCalls := filepath.Join(f.root, "artifact-calls")
	f.env = []string{"SIDECAR_CALLS=" + sidecarCalls, "ARTIFACT_CALLS=" + artifactCalls}
	flakyCurl := `#!/bin/sh
echo "$@" >> "$CALLS"
out="" url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) case "$1" in --proto|--proto-redir|--retry|--connect-timeout|--max-time|--max-filesize|--speed-limit|--speed-time|--write-out|--continue-at) shift ;; esac; shift ;;
    *) url="$1"; shift ;;
  esac
done
file="$RELEASE/${url##*/}"
[ -f "$file" ] || exit 22
counter="$ARTIFACT_CALLS"
case "$url" in
  *.sha256) counter="$SIDECAR_CALLS" ;;
esac
n=0
[ -f "$counter" ] && n=$(cat "$counter")
n=$((n + 1))
echo "$n" > "$counter"
if [ "$n" -eq 1 ]; then
  printf '000'
  exit 35
fi
cp "$file" "$out"
printf '200'
`
	if err := os.WriteFile(filepath.Join(f.bin, "curl"), []byte(flakyCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	result := f.fetch()
	if result.code != 0 {
		t.Fatalf("rc %d: %s", result.code, result.stderr)
	}
	if binary, err := os.ReadFile(f.destination); err != nil || !bytes.Equal(binary, fetchAgent) {
		t.Fatalf("verified agent was not installed: %d bytes, %v", len(binary), err)
	}
	if raw, err := os.ReadFile(sidecarCalls); err != nil || strings.TrimSpace(string(raw)) != "2" {
		t.Fatalf("sidecar attempts = %q, %v; want 2", raw, err)
	}
	if raw, err := os.ReadFile(artifactCalls); err != nil || strings.TrimSpace(string(raw)) != "2" {
		t.Fatalf("artifact attempts = %q, %v; want 2", raw, err)
	}
	mustContain(t, result.stderr, "curl 35", "retry stderr")
	mustContain(t, result.stdout, "Retrying the host agent download…", "retry progress")
	digestFile := filepath.Join(filepath.Dir(f.destination), ".agent-download", "sha256")
	if _, err := os.Lstat(digestFile); !os.IsNotExist(err) {
		t.Fatalf("stale sha256 file was not removed after success: %v", err)
	}
}

func TestAgentDownloadStallAndCachedPartialCleanup(t *testing.T) {
	t.Run("stalled empty partial", func(t *testing.T) {
		f := newFetchFixture(t)
		f.publish(fetchAgent, "")
		stalledCurl := `#!/bin/sh
echo "$@" >> "$CALLS"
out="" url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) case "$1" in --proto|--proto-redir|--retry|--connect-timeout|--max-time|--max-filesize|--speed-limit|--speed-time|--write-out|--continue-at) shift ;; esac; shift ;;
    *) url="$1"; shift ;;
  esac
done
file="$RELEASE/${url##*/}"
[ -f "$file" ] || exit 22
case "$url" in
  *.sha256) cp "$file" "$out"; printf '200'; exit 0 ;;
esac
printf '000'
exit 35
`
		if err := os.WriteFile(filepath.Join(f.bin, "curl"), []byte(stalledCurl), 0o755); err != nil {
			t.Fatal(err)
		}
		result := f.fetch()
		if result.code != 1 {
			t.Fatalf("rc %d, want 1", result.code)
		}
		mustContain(t, result.stderr, "Retry the update to try again.", "stalled empty partial message")
		if strings.Contains(result.stderr, "resume from saved bytes") {
			t.Fatalf("empty partial claimed saved bytes: %s", result.stderr)
		}
	})

	t.Run("complete cached partial", func(t *testing.T) {
		f := newFetchFixture(t)
		f.publish(fetchAgent, "")
		sum := sha256.Sum256(fetchAgent)
		expected := hex.EncodeToString(sum[:])
		cacheDir := filepath.Join(filepath.Dir(f.destination), ".agent-download")
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cacheDir, "sha256"), []byte(expected+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cacheDir, "partial"), fetchAgent, 0o600); err != nil {
			t.Fatal(err)
		}
		result := f.fetch()
		if result.code != 0 {
			t.Fatalf("rc %d: %s", result.code, result.stderr)
		}
		if calls := f.curlCalls(); len(calls) != 1 || !strings.HasSuffix(calls[0], ".sha256") {
			t.Fatalf("expected only sidecar fetch when cached partial is complete, got %v", calls)
		}
		if _, err := os.Lstat(filepath.Join(cacheDir, "sha256")); !os.IsNotExist(err) {
			t.Fatalf("cached partial path left stale sha256 marker: %v", err)
		}
	})
}

func TestAgentFetchUsesConfiguredHTTPSBundleChecksum(t *testing.T) {
	f := newFetchFixture(t)
	f.writeBundle([][2]string{{"sbin/easy-ha-proxy-agent", string(fetchAgent)}})
	name := "easy-ha-proxy-native-linux-amd64.tar.gz"
	archive, err := os.ReadFile(filepath.Join(f.root, "bundles", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.release, name), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256(archive)
	vars := "native_release_base_url: https://releases.example.test/native\nnative_release_checksums:\n  amd64: '" + hex.EncodeToString(checksum[:]) + "'\n"
	if err := os.WriteFile(filepath.Join(f.config, "vars.yml"), []byte(vars), 0o600); err != nil {
		t.Fatal(err)
	}
	result := f.fetch()
	if result.code != 0 {
		t.Fatalf("rc %d: %s", result.code, result.stderr)
	}
	if calls := f.curlCalls(); len(calls) != 1 || !strings.HasSuffix(calls[0], "/native/"+name) {
		t.Fatalf("curl: %v", calls)
	}
	if binary, err := os.ReadFile(f.destination); err != nil || !bytes.Equal(binary, fetchAgent) {
		t.Fatalf("agent = %q, %v", binary, err)
	}
}

func TestAgentFetchRequiresSignatureBeforeDockerExtraction(t *testing.T) {
	f := newFetchFixture(t)
	ref := "clllagob/haproxy-admin-ui@sha256:" + strings.Repeat("1", 64)
	docker := `#!/bin/sh
case "$1:$2" in
  pull:--) ;;
  image:inspect) printf '%s\n' '` + ref + `' ;;
  *) echo "unexpected Docker extraction" >> "$CALLS"; exit 1 ;;
esac
`
	cosign := `#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
exit 1
`
	for name, body := range map[string]string{"docker": docker, "cosign": cosign} {
		if err := os.WriteFile(filepath.Join(f.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.config, "vars.yml"), []byte("'native_release_verify_signature': true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := f.fetch()
	if result.code == 0 {
		t.Fatal("installed agent after signature verification failed")
	}
	if calls := f.curlCalls(); len(calls) != 1 || !strings.HasSuffix(calls[0], " -- "+ref) {
		t.Fatalf("expected only verification of the immutable OCI digest, got %v", calls)
	}
}

func TestABuildNotYetPublishedSaysSo(t *testing.T) {
	f := newFetchFixture(t)
	result := f.fetch()
	if result.code != 1 {
		t.Fatalf("rc %d, want 1", result.code)
	}
	mustContain(t, result.stderr, "could not fetch the published SHA-256", "fetch stderr")
	mustContain(t, result.stderr, "wait for the CI release assets", "fetch stderr")
	if _, err := os.Lstat(f.destination); !os.IsNotExist(err) {
		t.Fatal("the agent was installed")
	}
}

func TestASourceOfUnknownRevisionIsRefused(t *testing.T) {
	f := newFetchFixture(t)
	f.writeRevision("main")
	result := f.fetch()
	if result.code != 1 {
		t.Fatalf("rc %d, want 1", result.code)
	}
	mustContain(t, result.stderr, "cannot tell which revision", "fetch stderr")
	if calls := f.curlCalls(); len(calls) != 0 {
		t.Fatalf("curl was called: %v", calls)
	}
}

func TestAHostWithALocalBundleTakesTheAgentFromIt(t *testing.T) {
	f := newFetchFixture(t)
	f.writeBundle([][2]string{
		{"./sbin/easy-ha-proxy-agent", string(fetchAgent)},
		{"./sbin/guardd-core", "guardd\n"},
	})
	bundles := filepath.Join(f.root, "bundles")
	if err := os.WriteFile(filepath.Join(f.config, "vars.yml"),
		[]byte("haproxy_admin_image: x\nnative_local_bundle_dir: \""+bundles+"\"  # offline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Neither the revision nor the network is needed.
	if err := os.Remove(filepath.Join(f.source, ".easy-ha-proxy-source-revision")); err != nil {
		t.Fatal(err)
	}
	result := f.fetch()
	if result.code != 0 {
		t.Fatalf("rc %d: %s", result.code, result.stderr)
	}
	if raw, _ := os.ReadFile(f.destination); string(raw) != string(fetchAgent) {
		t.Fatal("the agent did not come from the bundle")
	}
	if calls := f.curlCalls(); len(calls) != 0 {
		t.Fatalf("curl was called: %v", calls)
	}
}

func TestALocalBundleWithoutTheAgentIsRefused(t *testing.T) {
	f := newFetchFixture(t)
	f.writeBundle([][2]string{{"sbin/guardd-core", "x"}})
	bundles := filepath.Join(f.root, "bundles")
	if err := os.WriteFile(filepath.Join(f.config, "vars.yml"),
		[]byte("native_local_bundle_dir: "+bundles+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	result := f.fetch()
	if result.code != 1 {
		t.Fatalf("rc %d, want 1", result.code)
	}
	mustContain(t, result.stderr, "holds no sbin/easy-ha-proxy-agent", "fetch stderr")
	if _, err := os.Lstat(f.destination); !os.IsNotExist(err) {
		t.Fatal("the agent was installed")
	}
}

func writeExecutable(path, text string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(text), 0o755)
}

// An older release moved the source and could not get the agent for it: the
// launcher puts the source back to what the host runs.
func TestTheLauncherReturnsTheSourceWhenItsAgentIsNotPublished(t *testing.T) {
	f := newFetchFixture(t)
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", f.source, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.Remove(filepath.Join(f.source, ".easy-ha-proxy-source-revision")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.source, "installer"), 0o755); err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(f.source, "installer", "easy-ha-proxy")
	for _, name := range []string{"easy-ha-proxy", "agent-fetch.sh"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot(t), "installer", name))
		if err != nil {
			t.Fatal(err)
		}
		// The launcher refuses to fetch as an ordinary user.
		raw = bytes.Replace(raw, []byte(`[[ "${EUID}" -ne 0 ]]`), []byte("false"), 1)
		if err := os.WriteFile(filepath.Join(f.source, "installer", name), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "installed")
	installed := git("rev-parse", "HEAD")
	git("commit", "-qm", "next", "--allow-empty")
	next := git("rev-parse", "HEAD")
	agent := filepath.Join(f.root, "agent")
	agentOf := func(path, revision, said string) {
		t.Helper()
		if err := writeExecutable(path, "#!/bin/sh\ncase \"$2\" in --probe) ;; --revision) echo "+revision+" ;; *) echo \""+said+" $*\" ;; esac\n"); err != nil {
			t.Fatal(err)
		}
	}
	agentOf(agent, installed, "ran")
	lock := filepath.Join(f.root, "run", "op.lock")
	edited := filepath.Join(f.source, "installer", "agent-fetch.sh")
	dirty := false
	run := func(env ...string) (string, int) {
		t.Helper()
		git("reset", "-q", "--hard", installed)
		git("reset", "-q", "--hard", next)
		if dirty {
			raw, _ := os.ReadFile(edited)
			if err := os.WriteFile(edited, append(raw, "# mine\n"...), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(launcher, "plan")
		cmd.Env = append([]string{"PATH=" + f.bin + ":/usr/bin:/bin", "RELEASE=" + f.release, "CALLS=" + f.calls,
			"EASY_HA_PROXY_CONFIG_DIR=" + f.config, "EASY_HA_PROXY_SOURCE_DIR=" + f.source, "EASY_HA_PROXY_AGENT_BIN=" + agent,
			"EASY_HA_PROXY_STAGED_AGENT=" + f.destination, "EASY_HA_PROXY_MAINTENANCE_LOCK=" + lock}, env...)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}

	out, code := run()
	if code != 0 || !strings.Contains(out, "ran cli plan") || git("rev-parse", "HEAD") != installed {
		t.Fatalf("exit %d: %s", code, out)
	}
	out, code = run("EASY_HA_PROXY_UPDATE_SOURCE_REFRESHED=1", "EASY_HA_PROXY_MAINTENANCE_LOCK_HELD=cli")
	if code != 1 || strings.Contains(out, "ran cli") || git("rev-parse", "HEAD") != installed {
		t.Fatalf("the interrupted update: exit %d: %s", code, out)
	}
	// The last update changed no binary: the staged agent runs that version, the
	// installed one is older.
	agentOf(agent, strings.Repeat("0", 40), "old")
	agentOf(f.destination, installed, "staged")
	if out, code = run(); code != 0 || !strings.Contains(out, "staged cli plan") || git("rev-parse", "HEAD") != installed {
		t.Fatalf("with a staged agent: exit %d: %s", code, out)
	}
	// Neither agent runs the previous version.
	agentOf(f.destination, strings.Repeat("1", 40), "other")
	if out, code = run(); code != 1 || git("rev-parse", "HEAD") != next {
		t.Fatalf("without a matching agent: exit %d: %s", code, out)
	}
	agentOf(agent, installed, "ran")
	// The newer source is what the host runs.
	record := filepath.Join(f.config, "applied-source.json")
	if err := os.WriteFile(record, []byte(`{"revision":"`+next+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code = run(); code != 1 || git("rev-parse", "HEAD") != next {
		t.Fatalf("an applied source: exit %d: %s", code, out)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	// Another operation is running: the source is not touched under it.
	holder := exec.Command("flock", lock, "sh", "-c", "echo; exec sleep 30")
	ready, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
	_, _ = ready.Read(make([]byte, 1))
	if out, code = run(); code != 1 || git("rev-parse", "HEAD") != next {
		t.Fatalf("during another operation: exit %d: %s", code, out)
	}
	_ = holder.Process.Kill()
	_ = holder.Wait()
	// Local changes are never dropped.
	dirty = true
	out, code = run()
	if raw, _ := os.ReadFile(edited); code != 1 || git("rev-parse", "HEAD") != next || !bytes.HasSuffix(raw, []byte("# mine\n")) {
		t.Fatalf("with local changes: exit %d: %s", code, out)
	}
}
