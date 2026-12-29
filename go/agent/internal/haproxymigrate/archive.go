package haproxymigrate

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/haproxypkg"
)

// An update needs the exact package it replaces, or it could not be undone.
// The distributions drop a build from their index as soon as a newer one is
// out, so the archive of the installed version is saved while it can still be
// had. Archives of earlier transactions serve as well.

const installedArchives = "installed"

var (
	dpkgInfoDir   = "/var/lib/dpkg/info"
	installedRoot = "/"
	// Where the distributions keep the builds their indexes no longer list.
	ubuntuBuilds = "https://launchpad.net/ubuntu/+archive/primary/+files/"
	debianBuilds = "https://snapshot.debian.org/"
)

func installedArchivePath(root, pkg, version string) string {
	return filepath.Join(root, installedArchives, pkg+"_"+url.PathEscape(version)+".deb")
}

// RollbackArchive is the path of the saved archive of exactly this package
// version, or "".
func RollbackArchive(root, pkg, version string) string {
	e := NewEngine(nil, nil)
	e.Paths.Root = root
	return e.savedPackage(pkg, version)
}

func (e *Engine) savedPackage(pkg, version string) string {
	if pkg == "" || version == "" {
		return ""
	}
	if path := installedArchivePath(e.Paths.Root, pkg, version); isRegularFile(path) && !isSymlink(path) {
		return path
	}
	entries, _ := os.ReadDir(e.Paths.Root)
	for _, entry := range entries {
		folder := filepath.Join(e.Paths.Root, entry.Name())
		state := e.ownedJournal(folder, entry.Name())
		if state == nil {
			continue
		}
		// After a rollback the installed version is the one the transaction
		// replaced, so its former packages count as well.
		if archive := savedArchive(folder, state, pkg, version); archive != "" {
			return archive
		}
	}
	return ""
}

// KeepInstalled saves the archives of the installed HAProxy packages that are
// not saved yet, and drops those of versions no longer installed.
func (e *Engine) KeepInstalled() error {
	if os.Getenv("EASY_HA_PROXY_MAINTENANCE_LOCK_HELD") != "" {
		return e.keepInstalled()
	}
	return e.withLock(e.keepInstalled)
}

func (e *Engine) keepInstalled() error {
	res, err := e.Host.Command([]string{"/usr/bin/dpkg", "--print-architecture"}, CmdOpts{Check: true})
	if err != nil {
		return err
	}
	architecture := strings.TrimSpace(res.Stdout)
	e.platform = haproxypkg.ReadPlatform(osReleasePath, architecture)
	if e.platform.Target == "" {
		return nil // no controlled updates here
	}
	packages, err := e.Host.Packages()
	if err != nil {
		return err
	}
	if err := privateDir(e.Paths.Root); err != nil {
		return err
	}
	store := filepath.Join(e.Paths.Root, installedArchives)
	if err := privateDir(store); err != nil {
		return err
	}
	current := map[string]bool{}
	var errs []error
	for _, pkg := range []string{"haproxy", "haproxy-awslc", "libssl-awslc"} {
		version := packages[pkg]
		if version == "" {
			continue
		}
		path := installedArchivePath(e.Paths.Root, pkg, version)
		current[filepath.Base(path)] = true
		if e.savedPackage(pkg, version) != "" {
			continue
		}
		errs = append(errs, e.keepPackage(store, path, pkg, version, architecture))
	}
	entries, err := os.ReadDir(store)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, entry := range entries {
		if !current[entry.Name()] {
			errs = append(errs, os.RemoveAll(filepath.Join(store, entry.Name())))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) keepPackage(store, path, pkg, version, architecture string) error {
	temp, err := os.MkdirTemp(store, ".download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	archive := filepath.Join(temp, "package.deb")
	if err := e.fetchPackage(temp, archive, pkg, version); err != nil {
		if e.fetchSuperseded(temp, archive, pkg, version, architecture) != nil {
			return migErr("The exact rollback archive is unavailable: %s", pkg)
		}
	}
	if err := e.checkDeb(archive, pkg, version, architecture); err != nil {
		return err
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		return err
	}
	return atomicWrite(path, raw, 0o600, 0, 0)
}

// fetchPackage downloads one exact version through APT, which verifies it.
func (e *Engine) fetchPackage(temp, destination, pkg, version string) error {
	if _, err := e.Host.Command([]string{
		"/usr/bin/apt-get", "-o", "APT::Get::AllowUnauthenticated=false",
		"download", pkg + "=" + version,
	}, CmdOpts{Cwd: temp, Check: true}); err != nil {
		return err
	}
	matches, _ := filepath.Glob(filepath.Join(temp, "*.deb"))
	if len(matches) != 1 {
		return migErr("Exact rollback package download is missing")
	}
	return os.Rename(matches[0], destination)
}

// fetchSuperseded gets the installed build of the distribution's haproxy that
// APT no longer lists. No APT signature covers it, so it is accepted only if
// it is the very package dpkg installed here.
func (e *Engine) fetchSuperseded(temp, destination, pkg, version, architecture string) error {
	if pkg != "haproxy" {
		return migErr("The package is not a build of the distribution")
	}
	const limit = 64 * 1024 * 1024
	// A file name in the archives leaves the epoch out.
	_, file, epoch := strings.Cut(version, ":")
	if !epoch {
		file = version
	}
	file = pkg + "_" + file + "_" + architecture + ".deb"
	switch e.platform.Distribution {
	case "Ubuntu":
		if err := e.download(ubuntuBuilds+url.PathEscape(file), destination, "", limit); err != nil {
			return err
		}
	case "Debian":
		index := filepath.Join(temp, "index.json")
		address := debianBuilds + "mr/binary/" + pkg + "/" + url.PathEscape(version) + "/binfiles"
		if err := e.download(address, index, "", 1024*1024); err != nil {
			return err
		}
		raw, err := os.ReadFile(index)
		if err != nil {
			return err
		}
		var found struct {
			Result []struct{ Architecture, Hash string }
		}
		if err := json.Unmarshal(raw, &found); err != nil {
			return err
		}
		digest := ""
		for _, build := range found.Result {
			if build.Architecture == architecture {
				digest = build.Hash
			}
		}
		if raw, err := hex.DecodeString(digest); err != nil || len(raw) != sha1.Size {
			return migErr("The Debian archive does not have this build")
		}
		if err := e.download(debianBuilds+"file/"+digest, destination, "", limit); err != nil {
			return err
		}
		data, err := os.ReadFile(destination)
		if err != nil {
			return err
		}
		if sum := sha1.Sum(data); hex.EncodeToString(sum[:]) != digest {
			return migErr("Repository object checksum mismatch")
		}
	default:
		return migErr("Unknown distribution")
	}
	return e.matchesInstalled(temp, destination, pkg)
}

// matchesInstalled compares an archive with what dpkg recorded when it
// installed the package: the maintainer scripts byte for byte, and every file
// by its checksum.
func (e *Engine) matchesInstalled(temp, archive, pkg string) error {
	differs := migErr("The downloaded package differs from the installed one")
	control := filepath.Join(temp, "control")
	if _, err := e.Host.Command([]string{"/usr/bin/dpkg-deb", "-e", archive, control}, CmdOpts{Check: true}); err != nil {
		return err
	}
	entries, err := os.ReadDir(control)
	if err != nil {
		return err
	}
	inArchive := map[string]bool{}
	for _, entry := range entries {
		inArchive[entry.Name()] = true
		if entry.Name() == "control" {
			continue // dpkg keeps its fields elsewhere, see below
		}
		got, err := os.ReadFile(filepath.Join(control, entry.Name()))
		if err != nil {
			return err
		}
		want, err := os.ReadFile(filepath.Join(dpkgInfoDir, pkg+"."+entry.Name()))
		if err != nil || !bytes.Equal(got, want) {
			return differs
		}
	}
	recorded, _ := filepath.Glob(filepath.Join(dpkgInfoDir, pkg+".*"))
	for _, path := range recorded {
		if kind := strings.TrimPrefix(filepath.Base(path), pkg+"."); kind != "list" && !inArchive[kind] {
			return differs
		}
	}
	// The fields that decide what else apt-get does with the package.
	format := "${Source}|${Essential}|${Protected}|${Pre-Depends}|${Depends}|${Recommends}|${Suggests}|${Breaks}|${Conflicts}|${Replaces}|${Provides}|${Enhances}"
	fields, err := e.Host.Command([]string{"/usr/bin/dpkg-deb", "--show", "--showformat=" + format, archive}, CmdOpts{Check: true})
	if err != nil {
		return err
	}
	installed, err := e.Host.Command([]string{"/usr/bin/dpkg-query", "--show", "--showformat=" + format, pkg}, CmdOpts{Check: true})
	if err != nil {
		return err
	}
	if fields.Stdout != installed.Stdout {
		return differs
	}
	list, err := os.ReadFile(filepath.Join(dpkgInfoDir, pkg+".list"))
	if err != nil {
		return err
	}
	paths := map[string]bool{}
	for _, line := range strings.Split(string(list), "\n") {
		if line != "" && line != "/." {
			paths[line] = true
		}
	}
	sums, err := os.ReadFile(filepath.Join(control, "md5sums"))
	if err != nil {
		return differs
	}
	want := map[string]string{}
	for _, line := range strings.Split(string(sums), "\n") {
		if sum, name, ok := strings.Cut(line, "  "); ok {
			want[name] = sum
		}
	}
	// The administrator may have changed a configuration file; dpkg knows the
	// checksum of the one it came with.
	res, err := e.Host.Command([]string{"/usr/bin/dpkg-query", "-W", "-f=${Conffiles}", pkg}, CmdOpts{Check: true})
	if err != nil {
		return err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 {
			want[strings.TrimPrefix(fields[0], "/")] = fields[1]
		}
	}
	files := filepath.Join(temp, "files")
	if _, err := e.Host.Command([]string{"/usr/bin/dpkg-deb", "-x", archive, files}, CmdOpts{Check: true}); err != nil {
		return err
	}
	err = filepath.WalkDir(files, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == files {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(files, path)
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !paths["/"+name] || requireRootOwner && (owner.Uid != 0 || owner.Gid != 0) {
			return differs
		}
		delete(paths, "/"+name)
		switch {
		case d.Type()&os.ModeSymlink != 0:
			// dpkg does not record where a link points; the installed one does.
			got, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if there, err := os.Readlink(filepath.Join(installedRoot, name)); err != nil || got != there {
				return differs
			}
			return nil
		case info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0o022 != 0:
			return differs
		case d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return differs
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := md5.Sum(raw)
		if want[name] != hex.EncodeToString(sum[:]) {
			return differs
		}
		delete(want, name)
		return nil
	})
	if err != nil {
		return err
	}
	if len(want) != 0 || len(paths) != 0 {
		return differs
	}
	return nil
}
