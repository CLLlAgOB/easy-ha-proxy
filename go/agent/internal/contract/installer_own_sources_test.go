package contract

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The launchers run or upload the files beside them only when no other user
// could have put or changed those files: a script saved in /tmp used to run an
// easy-ha-proxy-helper.sh that anybody had left there.

var launchers = []string{"install.sh", "install-remote.sh", "easy-ha-proxy-helper.sh"}

const (
	planted      = "echo BESIDE\n"
	downloadStub = `#!/bin/bash
while (( $# )); do
  if [[ "$1" == -o ]]; then printf 'echo DOWNLOADED\n' >"$2"; fi
  shift
done
`
	// Files whose name holds "foreign" in $FOREIGN belong to somebody else, and
	// $FILE_SYSTEM names the file system.
	statStub = `#!/bin/bash
if [[ "$1" == -f && -n "${FILE_SYSTEM:-}" ]]; then echo "${FILE_SYSTEM}"; exit 0; fi
if [[ "$1 $2" == "-c %u %a" && -n "${FOREIGN:-}" && "${*: -1}" == */"${FOREIGN}" ]]; then echo "4242 644"; exit 0; fi
exec REAL_STAT "$@"
`
)

type launcherStand struct {
	t   *testing.T
	dir string
	bin string
	env []string
}

func newLauncherStand(t *testing.T) *launcherStand {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX host")
	}
	for _, name := range []string{"bash", "stat"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip("needs " + name)
		}
	}
	stat, _ := exec.LookPath("stat")
	root := t.TempDir()
	s := &launcherStand{t: t, dir: filepath.Join(root, "place"), bin: filepath.Join(root, "bin")}
	for _, dir := range []string{s.dir, s.bin} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"curl": downloadStub, "stat": strings.Replace(statStub, "REAL_STAT", stat, 1),
		"ssh": "#!/bin/sh\necho /tmp/easy-ha-proxy-stage.test01\n", "scp": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *launcherStand) write(rel, text string) {
	s.t.Helper()
	path := filepath.Join(s.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// tree puts the real launcher next to stand-ins for the rest of a checkout.
func (s *launcherStand) tree(launcher string) {
	s.t.Helper()
	for _, rel := range []string{"install-local.sh", "install-remote.sh", "easy-ha-proxy-helper.sh", "installer/easy-ha-proxy",
		"installer/agent-fetch.sh", "ansible/easy-ha-proxy.yml", "ansible/authelia.yml", "ansible/roles/x.yml"} {
		s.write(rel, planted)
	}
	s.write(launcher, read(s.t, launcher))
}

func (s *launcherStand) chmod(mode os.FileMode, rels ...string) {
	s.t.Helper()
	for _, rel := range rels {
		if err := os.Chmod(filepath.Join(s.dir, filepath.FromSlash(rel)), mode); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *launcherStand) chmodAll(dirs, files os.FileMode) {
	s.t.Helper()
	err := filepath.WalkDir(s.dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(path, dirs)
		}
		return os.Chmod(path, files)
	})
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s *launcherStand) run(args ...string) (string, bool) {
	s.t.Helper()
	cmd := exec.Command("bash", args...)
	cmd.Dir = filepath.Dir(s.dir)
	cmd.Env = append(append(os.Environ(), "PATH="+s.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"EASY_HA_PROXY_RAW_BASE=https://mirror.example.com", "HOME="+filepath.Dir(s.dir)), s.env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.t.Fatal(err)
	}
	return string(out), err == nil
}

func (s *launcherStand) launch(launcher string, args ...string) (string, bool) {
	s.t.Helper()
	return s.run(append([]string{filepath.Join(s.dir, launcher)}, args...)...)
}

func TestInstallDownloadsWhenItIsSavedInASharedDirectory(t *testing.T) {
	s := newLauncherStand(t)
	s.tree("install.sh")
	s.chmod(os.ModeSticky|0o777, ".")
	for _, args := range [][]string{{"status"}, {"local"}, {"remote", "admin@192.0.2.10"}} {
		out, ok := s.launch("install.sh", args...)
		if !ok || !strings.Contains(out, "DOWNLOADED") || strings.Contains(out, "BESIDE") {
			t.Errorf("%v ran a file from the shared directory: ok=%v\n%s", args, ok, out)
		}
		mustContain(t, out, "are ignored", "the warning")
	}
	// Nothing there may be uploaded to a server or sourced either.
	s.write("live/x", "")
	s.write("inventory.ini", "gateway ansible_host=192.0.2.10\n")
	for _, args := range [][]string{{"sync-source"}, {"prepare-legacy", filepath.Join(s.dir, "live")},
		{"stage-legacy", s.dir}, {"restore-full", filepath.Join(s.dir, "inventory.ini")}} {
		out, ok := s.launch("install.sh", args...)
		if ok || !strings.Contains(out, "source tree not found") || strings.Contains(out, "BESIDE") {
			t.Errorf("%v used the shared directory as a source tree: ok=%v\n%s", args, ok, out)
		}
	}
}

func TestInstallUsesARealCheckout(t *testing.T) {
	for name, c := range map[string]struct {
		dirs, files os.FileMode
		env         []string
	}{
		"private":              {0o700, 0o600, nil},
		"plain":                {0o755, 0o644, nil},
		"umask 002":            {0o775, 0o664, nil},
		"Windows drive in WSL": {0o777, 0o777, []string{"FILE_SYSTEM=v9fs"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLauncherStand(t)
			s.tree("install.sh")
			s.chmodAll(c.dirs, c.files)
			s.env = c.env
			for _, args := range [][]string{{"status"}, {"remote", "admin@192.0.2.10"}} {
				if out, ok := s.launch("install.sh", args...); !ok || !strings.Contains(out, "BESIDE") || strings.Contains(out, "DOWNLOADED") {
					t.Errorf("%v did not use the checkout: ok=%v\n%s", args, ok, out)
				}
			}
			s.write("inventory.ini", "gateway ansible_host=192.0.2.10\n")
			if out, ok := s.launch("install.sh", "sync-source", filepath.Join(s.dir, "inventory.ini")); !ok || !strings.Contains(out, "BESIDE") {
				t.Errorf("sync-source did not use the checkout: ok=%v\n%s", ok, out)
			}
		})
	}
}

func TestInstallStopsOnACheckoutOthersCanChange(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*launcherStand)
		want   string
	}{
		"open file":              {func(s *launcherStand) { s.chmod(0o666, "easy-ha-proxy-helper.sh") }, "Every user of this machine can change"},
		"open directory":         {func(s *launcherStand) { s.chmod(0o777, ".") }, "Every user of this machine can change"},
		"foreign file":           {func(s *launcherStand) { s.env = []string{"FOREIGN=install-local.sh"} }, "belongs to another user"},
		"foreign file, WSL disk": {func(s *launcherStand) { s.env = []string{"FOREIGN=install-local.sh", "FILE_SYSTEM=v9fs"} }, "belongs to another user"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLauncherStand(t)
			s.tree("install.sh")
			c.change(s)
			out, ok := s.launch("install.sh", "status")
			if ok || strings.Contains(out, "BESIDE") || strings.Contains(out, "DOWNLOADED") {
				t.Errorf("ok=%v\n%s", ok, out)
			}
			mustContain(t, out, c.want, "the message")
		})
	}
	s := newLauncherStand(t)
	s.tree("install.sh")
	s.env = []string{"FOREIGN=installer/agent-fetch.sh"}
	if out, ok := s.launch("install.sh", "sync-source"); ok || !strings.Contains(out, "agent-fetch.sh belongs to another user") {
		t.Errorf("a foreign file of the tree would be uploaded: ok=%v\n%s", ok, out)
	}
}

func TestRemoteLauncherLeavesASharedDirectoryAlone(t *testing.T) {
	s := newLauncherStand(t)
	s.tree("install-remote.sh")
	remote := func(args ...string) (string, bool) {
		return s.launch("install-remote.sh", append([]string{"--host", "192.0.2.10", "--user", "admin"}, args...)...)
	}
	out, ok := remote("--action", "status")
	if !ok || !strings.Contains(out, "Using local installer") || !strings.Contains(out, "Using local maintenance helper") {
		t.Fatalf("a checkout: ok=%v\n%s", ok, out)
	}
	if out, ok = remote("--action", "promote-production", "--dry-run"); !ok {
		t.Fatalf("a checkout: %s", out)
	}
	s.chmod(os.ModeSticky|0o777, ".")
	out, ok = remote("--action", "status")
	if !ok || strings.Contains(out, "Using local") || !strings.Contains(out, "Downloading local installer") {
		t.Errorf("a shared directory: ok=%v\n%s", ok, out)
	}
	for _, args := range [][]string{{"--action", "promote-production"}, {"--action", "install", "--source", "local"},
		{"--action", "repair", "--source", "local"}} {
		if out, ok = remote(args...); ok || !strings.Contains(out, "source tree") {
			t.Errorf("%v uploads a tree from a shared directory: ok=%v\n%s", args, ok, out)
		}
	}
	// Named on the command line, it is the user's own choice.
	if out, ok = remote("--action", "promote-production", "--source-root", s.dir, "--dry-run"); !ok {
		t.Errorf("--source-root: %s", out)
	}
	// Piped into bash, the script looks in the current directory.
	script := `cd "$1" && bash <(cat install-remote.sh) --host 192.0.2.10 --action promote-production --dry-run`
	if out, ok = s.run("-c", script, "bash", s.dir); ok || !strings.Contains(out, "source tree not found") {
		t.Errorf("the current directory is shared: ok=%v\n%s", ok, out)
	}
}

func TestHelperLeavesASharedDirectoryAlone(t *testing.T) {
	helper := read(t, "easy-ha-proxy-helper.sh")
	s := newLauncherStand(t)
	s.tree("easy-ha-proxy-helper.sh")
	script := "set -Eeuo pipefail\nproduct=easy-ha-proxy local_installer='' raw_base=https://mirror.example.com\n" +
		"die() { echo \"$*\"; exit 1; }\nlog() { :; }\nmessage() { echo \"$1\"; }\nhelper_path=\"$1\"\n" +
		shellFunction(t, helper, "shared_directory") + shellFunction(t, helper, "own_sources") +
		shellFunction(t, helper, "ensure_local_installer") + "ensure_local_installer\nbash \"${local_installer}\"\n"
	path := filepath.Join(s.dir, "easy-ha-proxy-helper.sh")
	if out, ok := s.run("-c", script, "bash", path); !ok || !strings.Contains(out, "BESIDE") {
		t.Errorf("a checkout: ok=%v\n%s", ok, out)
	}
	s.chmod(os.ModeSticky|0o777, ".")
	if out, ok := s.run("-c", script, "bash", path); !ok || !strings.Contains(out, "DOWNLOADED") || strings.Contains(out, "BESIDE") {
		t.Errorf("a shared directory: ok=%v\n%s", ok, out)
	}
}

func TestInventoriesOfOtherUsersAreNotOfferedInASharedDirectory(t *testing.T) {
	s := newLauncherStand(t)
	text := read(t, "install.sh")
	script := "set -Eeuo pipefail\ndeclare -a inventory_candidates\n" + shellFunction(t, text, "shared_directory") +
		shellFunction(t, text, "discover_inventory_files") + "cd \"$1\"\ndiscover_inventory_files\necho \"${#inventory_candidates[@]}\" \"${inventory_candidates[@]##*/}\"\n"
	s.write("inventory.ini", "")
	// Stands for a file of somebody else: the owner looked at is root.
	if err := os.Symlink("/etc/passwd", filepath.Join(s.dir, "inventory-other.ini")); err != nil {
		t.Fatal(err)
	}
	if out, _ := s.run("-c", script, "bash", s.dir); strings.TrimSpace(out) != "2 inventory.ini inventory-other.ini" {
		t.Errorf("a private directory: %q", out)
	}
	if os.Geteuid() == 0 {
		t.Skip("root owns both files")
	}
	s.chmod(os.ModeSticky|0o777, ".")
	if out, _ := s.run("-c", script, "bash", s.dir); strings.TrimSpace(out) != "1 inventory.ini" {
		t.Errorf("a shared directory: %q", out)
	}
}

func shellFunction(t *testing.T, text, name string) string {
	t.Helper()
	body := regexp.MustCompile(`(?ms)^` + name + `\(\) \{\n.*?^\}\n`).FindString(text)
	if body == "" {
		t.Fatalf("no function %s", name)
	}
	return body
}

func TestLaunchersCheckTheFilesBesideThemTheSameWay(t *testing.T) {
	for _, name := range []string{"shared_directory", "own_sources"} {
		first := shellFunction(t, read(t, launchers[0]), name)
		for _, launcher := range launchers[1:] {
			if shellFunction(t, read(t, launcher), name) != first {
				t.Errorf("%s of %s differs from %s", name, launcher, launchers[0])
			}
		}
	}
}

// After "sudo git pull" a checkout holds files of root and of the account that
// ran sudo. The tests do not run as root, so EUID is replaced by a variable.
func TestLaunchersTrustTheAccountThatRanSudo(t *testing.T) {
	for _, launcher := range launchers {
		text := read(t, launcher)
		script := "set -Eeuo pipefail\nproduct=easy-ha-proxy\ndie() { echo \"$*\"; exit 1; }\n" + shellFunction(t, text, "shared_directory") +
			strings.ReplaceAll(shellFunction(t, text, "own_sources"), "EUID", "TEST_EUID") +
			"own_sources \"$1/install.sh\" \"$1\" install-local.sh\necho TRUSTED\n"
		s := newLauncherStand(t)
		s.tree("install.sh")
		for name, c := range map[string]struct {
			env     []string
			trusted bool
		}{
			"sudo caller":   {[]string{"TEST_EUID=0", "SUDO_UID=4242"}, true},
			"third owner":   {[]string{"TEST_EUID=0", "SUDO_UID=4243"}, false},
			"not a number":  {[]string{"TEST_EUID=0", "SUDO_UID=1 4242"}, false},
			"root, no sudo": {[]string{"TEST_EUID=0", "SUDO_UID="}, false},
			"not root":      {[]string{"TEST_EUID=4243", "SUDO_UID=4242"}, false},
		} {
			s.env = append(c.env, "FOREIGN=install-local.sh")
			out, ok := s.run("-c", script, "bash", s.dir)
			if ok != c.trusted || strings.Contains(out, "TRUSTED") != c.trusted ||
				strings.Contains(out, "belongs to another user") == c.trusted {
				t.Errorf("%s, %s: ok=%v\n%s", launcher, name, ok, out)
			}
		}
	}
}

func TestDocumentsSaveTheInstallerInAPrivateDirectory(t *testing.T) {
	for _, name := range []string{"README.md", "README.ru.md", "docs/guide.md", "docs/guide.ru.md", "docs/installer.md",
		"docs/installer.ru.md", "docs/quickstart.md", "docs/quickstart.ru.md", "install-local.sh"} {
		if strings.Contains(read(t, name), "/tmp/easy-ha-proxy-install") {
			t.Errorf("%s runs the installer from a directory every user can write to", name)
		}
	}
}

// A checkout on a Windows drive shows every mode as 0777, and root unpacks
// the bundle on the server.
func TestSourceBundleIsWritableByRootOnly(t *testing.T) {
	s := newLauncherStand(t)
	s.tree("install-remote.sh")
	s.write("install.sh", planted)
	s.chmodAll(0o777, 0o777)
	s.chmod(0o755, "installer/easy-ha-proxy")
	text := read(t, "install-remote.sh")
	archive := filepath.Join(filepath.Dir(s.dir), "source.tgz")
	script := "set -Eeuo pipefail\n" + shellFunction(t, text, "write_source_revision_marker") +
		shellFunction(t, text, "build_source_archive") + "build_source_archive \"$1\" \"$2\"\n"
	if out, ok := s.run("-c", script, "bash", s.dir, archive); !ok {
		t.Fatal(out)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]int64{}
	for reader := tar.NewReader(unzipped); ; {
		header, err := reader.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		modes[strings.TrimSuffix(header.Name, "/")] = header.Mode
		if header.Mode&0o022 != 0 || header.Uid != 0 || header.Gid != 0 {
			t.Errorf("%s: mode %o, owner %d:%d", header.Name, header.Mode, header.Uid, header.Gid)
		}
	}
	if modes["installer"] != 0o755 || modes["installer/easy-ha-proxy"] != 0o755 || modes["installer/agent-fetch.sh"] != 0o755 {
		t.Errorf("modes: %v", modes)
	}
}

func TestUnpackedSourceIsClosedToOthersBeforeItRuns(t *testing.T) {
	remote := read(t, "install-remote.sh")
	for _, tree := range []string{"${next_source}", "/opt/easy-ha-proxy/source", "${remote_recovery_root}"} {
		unpacked := strings.Count(remote, "tar -xzf ${remote_source_archive} -C "+tree)
		if closed := strings.Count(remote, "chmod -R go-w "+tree); unpacked == 0 || closed != unpacked {
			t.Errorf("%s is unpacked %d times and closed to others %d times", tree, unpacked, closed)
		}
	}
	local := read(t, "install-local.sh")
	closed, used := strings.Index(local, `chmod -R go-w "${source_dir}"`), strings.Index(local, `source "${source_dir}/installer/agent-fetch.sh"`)
	if closed < 0 || used < closed {
		t.Error("install-local.sh sources the tree before other users lose write access to it")
	}
}
