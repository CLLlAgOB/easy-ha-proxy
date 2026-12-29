package haproxymigrate

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// packageHost emulates dpkg for one installed distribution package whose
// archive is served by the distribution's archive only.
type packageHost struct {
	*Engine
	fake    *fakeHost
	control map[string]string // the maintainer files in the archive
	files   map[string]string // the data files in the archive
	fields  string            // the dependencies in the archive
	links   map[string]string // "" is a directory
	modes   map[string]os.FileMode
	served  string
	listed  bool
	asked   []string
}

func newPackageHost(t *testing.T, release, version string) *packageHost {
	saveMigGlobals(t)
	oldRelease, oldInfo, oldRoot, oldUbuntu, oldDebian := osReleasePath, dpkgInfoDir, installedRoot, ubuntuBuilds, debianBuilds
	t.Cleanup(func() {
		osReleasePath, dpkgInfoDir, installedRoot, ubuntuBuilds, debianBuilds = oldRelease, oldInfo, oldRoot, oldUbuntu, oldDebian
	})
	requireRootOwner = false
	t.Setenv("EASY_HA_PROXY_MAINTENANCE_LOCK_HELD", "updated")
	dir := t.TempDir()
	h := &packageHost{served: "archive of " + version}
	sum := func(s string) string { d := md5.Sum([]byte(s)); return hex.EncodeToString(d[:]) }
	h.files = map[string]string{"usr/sbin/haproxy": "binary", "etc/haproxy/haproxy.cfg": "shipped"}
	h.control = map[string]string{"control": "Package: haproxy\n", "postinst": "#!/bin/sh\n", "conffiles": "/etc/haproxy/haproxy.cfg\n",
		"md5sums": sum("binary") + "  usr/sbin/haproxy\n"}

	osReleasePath, dpkgInfoDir = filepath.Join(dir, "os-release"), filepath.Join(dir, "info")
	write := func(path, text string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(osReleasePath, release)
	installedRoot = filepath.Join(dir, "root")
	h.fields, h.modes = "Depends: libc6", map[string]os.FileMode{}
	h.links = map[string]string{"usr/sbin/haproxy-link": "haproxy"}
	write(filepath.Join(installedRoot, "usr/sbin/haproxy"), "binary")
	if err := os.Symlink("haproxy", filepath.Join(installedRoot, "usr/sbin/haproxy-link")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dpkgInfoDir, "haproxy.list"), "/.\n/usr\n/usr/sbin\n/usr/sbin/haproxy\n/usr/sbin/haproxy-link\n/etc\n/etc/haproxy\n/etc/haproxy/haproxy.cfg\n")
	for name, text := range h.control {
		if name != "control" {
			write(filepath.Join(dpkgInfoDir, "haproxy."+name), text)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.asked = append(h.asked, r.URL.EscapedPath())
		if strings.Contains(r.URL.Path, "binfiles") {
			d := sha1.Sum([]byte("archive of " + version))
			fmt.Fprintf(w, `{"result":[{"architecture":"arm64","hash":"00"},{"architecture":"amd64","hash":"%x"}]}`, d)
			return
		}
		_, _ = w.Write([]byte(h.served))
	}))
	t.Cleanup(server.Close)
	ubuntuBuilds, debianBuilds = server.URL+"/ubuntu/", server.URL+"/debian/"

	h.fake = &fakeHost{}
	h.fake.pkgsFn = func() (map[string]string, error) { return map[string]string{"haproxy": version}, nil }
	h.fake.cmdFn = func(args []string, o CmdOpts) (CmdResult, error) {
		switch {
		case args[len(args)-1] == "--print-architecture":
			return CmdResult{Stdout: "amd64\n"}, nil
		case strings.HasSuffix(args[0], "apt-get"):
			if !h.listed {
				return CmdResult{Code: 100}, errors.New("version not found")
			}
			write(filepath.Join(o.Cwd, "haproxy.deb"), "from apt")
		case strings.HasSuffix(args[0], "dpkg-deb") && args[1] == "-e":
			for name, text := range h.control {
				write(filepath.Join(args[3], name), text)
			}
		case strings.HasSuffix(args[0], "dpkg-deb") && args[1] == "-x":
			for name, text := range h.files {
				path := filepath.Join(args[3], name)
				write(path, text)
				if mode := h.modes[name]; mode != 0 {
					if err := os.Chmod(path, mode); err != nil {
						t.Fatal(err)
					}
				}
			}
			for name, to := range h.links {
				path := filepath.Join(args[3], name)
				err := os.MkdirAll(filepath.Dir(path), 0o755)
				if to == "" {
					err = errors.Join(err, os.Mkdir(path, 0o755))
				} else {
					err = errors.Join(err, os.Symlink(to, path))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
		case strings.HasSuffix(args[0], "dpkg-deb") && args[1] == "--show":
			return CmdResult{Stdout: h.fields}, nil
		case strings.HasSuffix(args[0], "dpkg-query") && args[1] == "--show":
			return CmdResult{Stdout: "Depends: libc6"}, nil
		case strings.HasSuffix(args[0], "dpkg-deb"):
			fields := map[string]string{"Package": "haproxy", "Version": version, "Architecture": "amd64"}
			if len(args) == 4 {
				return CmdResult{Stdout: fields[args[3]] + "\n"}, nil
			}
			return CmdResult{Stdout: "Package: haproxy\nVersion: " + version + "\nArchitecture: amd64\n"}, nil
		case strings.HasSuffix(args[0], "dpkg-query"):
			return CmdResult{Stdout: "\n /etc/haproxy/haproxy.cfg " + sum("shipped") + "\n"}, nil
		}
		return CmdResult{}, nil
	}
	p := DefaultPaths()
	p.Root, p.Lock = filepath.Join(dir, "state"), filepath.Join(dir, "lock")
	h.Engine = NewEngine(&p, h.fake)
	return h
}

const (
	noble    = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	bookworm = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
)

func TestTheInstalledPackageIsKeptWhileAPTStillHasIt(t *testing.T) {
	h := newPackageHost(t, noble, "2.8.5-1ubuntu3.3")
	h.listed = true
	old := installedArchivePath(h.Paths.Root, "haproxy", "2.8.5-1ubuntu3.2")
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.KeepInstalled(); err != nil {
		t.Fatal(err)
	}
	path := RollbackArchive(h.Paths.Root, "haproxy", "2.8.5-1ubuntu3.3")
	if raw, _ := os.ReadFile(path); string(raw) != "from apt" || lexists(old) || len(h.asked) != 0 {
		t.Fatalf("saved %q at %q, the old one is left: %v, asked %v", raw, path, lexists(old), h.asked)
	}
	// It is there for the update once the repository has dropped the version.
	h.listed = false
	h.Directory = filepath.Join(h.Paths.Root, recoveryID)
	if err := os.MkdirAll(h.Directory, 0o700); err != nil {
		t.Fatal(err)
	}
	h.State["architecture"] = "amd64"
	target := filepath.Join(h.Directory, "haproxy-old.deb")
	if _, err := h.replacedPackage("haproxy", "2.8.5-1ubuntu3.3", target); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "from apt" || len(h.asked) != 0 {
		t.Fatalf("rollback package %q, asked %v", raw, h.asked)
	}
}

func TestASupersededPackageComesFromTheDistributionArchive(t *testing.T) {
	for release, want := range map[string]string{
		noble:    "/ubuntu/haproxy_2.8.5-1ubuntu3.3_amd64.deb",
		bookworm: "/debian/mr/binary/haproxy/2.8.5-1ubuntu3.3/binfiles",
	} {
		h := newPackageHost(t, release, "2.8.5-1ubuntu3.3")
		if err := h.KeepInstalled(); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(RollbackArchive(h.Paths.Root, "haproxy", "2.8.5-1ubuntu3.3"))
		if string(raw) != h.served || h.asked[0] != want {
			t.Fatalf("saved %q, asked %v", raw, h.asked)
		}
	}
}

func TestAForeignArchiveIsRefused(t *testing.T) {
	for name, change := range map[string]func(h *packageHost){
		"another script":        func(h *packageHost) { h.control["postinst"] = "#!/bin/sh\nevil\n" },
		"an added script":       func(h *packageHost) { h.control["preinst"] = "#!/bin/sh\nevil\n" },
		"a missing script":      func(h *packageHost) { delete(h.control, "postinst") },
		"another binary":        func(h *packageHost) { h.files["usr/sbin/haproxy"] = "evil" },
		"another configuration": func(h *packageHost) { h.files["etc/haproxy/haproxy.cfg"] = "evil" },
		"an added file":         func(h *packageHost) { h.files["etc/cron.d/evil"] = "evil" },
		"another dependency":    func(h *packageHost) { h.fields = "Depends: evil" },
		"a writable binary":     func(h *packageHost) { h.modes["usr/sbin/haproxy"] = 0o777 },
		"an added link":         func(h *packageHost) { h.links["etc/evil"] = "/etc/shadow" },
		"an added directory":    func(h *packageHost) { h.links["etc/haproxy/evil"] = "" },
		"another link":          func(h *packageHost) { h.links["usr/sbin/haproxy-link"] = "/tmp/evil" },
		"a missing link":        func(h *packageHost) { delete(h.links, "usr/sbin/haproxy-link") },
		"a missing file":        func(h *packageHost) { delete(h.files, "usr/sbin/haproxy") },
	} {
		h := newPackageHost(t, noble, "2.8.5-1ubuntu3.3")
		change(h)
		if err := h.KeepInstalled(); err == nil || RollbackArchive(h.Paths.Root, "haproxy", "2.8.5-1ubuntu3.3") != "" {
			t.Errorf("%s: accepted", name)
		}
	}
	h := newPackageHost(t, bookworm, "2.8.5-1ubuntu3.3")
	h.served = "changed on the way"
	if err := h.KeepInstalled(); err == nil {
		t.Error("a file with another checksum was accepted")
	}
}
