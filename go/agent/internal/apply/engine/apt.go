package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// AptCache is the apt module's update_cache with cache_valid_time: refresh
// the package lists when they are older than ValidTime (0 refreshes always).
type AptCache struct{ ValidTime time.Duration }

func (a *AptCache) Describe() string { return "apt update" }

// listsAge is how Ansible's apt module dates the cache: the update-success
// stamp, else the lists directory.
func listsAge(sys *System) (time.Duration, bool) {
	for _, p := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"} {
		if fi, err := os.Stat(sys.Path(p)); err == nil {
			return time.Since(fi.ModTime()), true
		}
	}
	return 0, false
}

func (a *AptCache) Check(sys *System) (Change, error) {
	if age, ok := listsAge(sys); ok && a.ValidTime > 0 && age < a.ValidTime {
		return Change{}, nil
	}
	return Change{Needed: true, Summary: "refresh the package lists"}, nil
}

// AptLockTimeout makes apt-get wait for another package manager: a fresh
// server runs its own updates right after the first boot.
const AptLockTimeout = "DPkg::Lock::Timeout=300"

// "apt-get update" has no such option for the lock of the package lists.
const (
	aptListsAttempts = 60
	aptListsPause    = 5 * time.Second
)

var aptListsSleep = time.Sleep

func (a *AptCache) Apply(sys *System, _ Change) error {
	for attempt := 1; ; attempt++ {
		out, code, err := sys.Exec("env", "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", "apt-get", "update", "-q",
			"-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30")
		if err != nil {
			return err
		}
		if code == 0 {
			return nil
		}
		if attempt >= aptListsAttempts || !strings.Contains(out, "Could not get lock") {
			return fmt.Errorf("apt-get update: exit %d %s", code, strings.TrimSpace(out))
		}
		aptListsSleep(aptListsPause)
	}
}

// AptInstall is the apt module installing packages, with optional version
// globs ("haproxy-awslc=3.4.*") and policy_rc_d (no service starts while
// it installs).
type AptInstall struct {
	Names     []string
	PolicyRcD int // 0 leaves services alone; 101 stops them from starting
	// UpdateCache and CacheValid are the task's update_cache and
	// cache_valid_time. A stale list is refreshed on apply, but as in the apt
	// module it is not a change by itself when the task names packages.
	UpdateCache bool
	CacheValid  time.Duration

	missing []string
	stale   bool
}

func (a *AptInstall) Describe() string { return "apt install " + strings.Join(a.Names, " ") }

func (a *AptInstall) Check(sys *System) (Change, error) {
	a.missing = nil
	versions := map[string]string{}
	out, _, err := sys.Exec("dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n")
	if err != nil {
		return Change{}, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) == 3 && len(f[1]) >= 2 && f[1][1] == 'i' {
			versions[strings.SplitN(f[0], ":", 2)[0]] = f[2]
		}
	}
	for _, spec := range a.Names {
		name, want, pinned := strings.Cut(spec, "=")
		have, ok := versions[name]
		if !ok {
			a.missing = append(a.missing, spec)
			continue
		}
		if pinned {
			if match, _ := path.Match(want, have); !match {
				a.missing = append(a.missing, spec)
			}
		}
	}
	if a.UpdateCache {
		age, ok := listsAge(sys)
		a.stale = !ok || a.CacheValid == 0 || age >= a.CacheValid
	}
	if len(a.missing) == 0 {
		if a.stale {
			return Change{Summary: "package lists refreshed on apply", Run: true}, nil
		}
		return Change{}, nil
	}
	return Change{Needed: true, Summary: "install " + strings.Join(a.missing, " ")}, nil
}

func (a *AptInstall) Apply(sys *System, _ Change) error {
	if a.stale {
		if err := (&AptCache{}).Apply(sys, Change{}); err != nil {
			return err
		}
	}
	if len(a.missing) == 0 {
		return nil
	}
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if a.PolicyRcD != 0 {
		policy := sys.Path("/usr/sbin/policy-rc.d")
		// If a crash leaves the file, only a package install that explicitly
		// sets this environment variable can use it to suppress starts.
		const policyEnv = "EHP_APT_SUPPRESS_SERVICE_START=1"
		script := fmt.Sprintf("#!/bin/sh\n[ \"${EHP_APT_SUPPRESS_SERVICE_START:-}\" = 1 ] || exit 0\nexit %d\n", a.PolicyRcD)
		f, err := os.OpenFile(policy, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		switch {
		case err == nil:
			defer os.Remove(policy)
			_, err := f.WriteString(script)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			env = append(env, policyEnv)
		case errors.Is(err, os.ErrExist):
			const maxPolicyInspectBytes = 4096
			raw, rerr := hostfile.ReadRegular(policy, maxPolicyInspectBytes)
			if rerr != nil {
				return fmt.Errorf("policy-rc.d already exists and cannot be inspected: %w", rerr)
			}
			switch string(raw) {
			case script:
				defer os.Remove(policy)
				env = append(env, policyEnv)
			case fmt.Sprintf("#!/bin/sh\nexit %d\n", a.PolicyRcD):
				// A crash of an older agent left the unconditional suppressor
				// behind; replace it so service starts work again outside this
				// install instead of being blocked forever.
				if err := hostfile.WriteAtomic(policy, []byte(script), 0o755); err != nil {
					return err
				}
				defer os.Remove(policy)
				env = append(env, policyEnv)
			default:
				return fmt.Errorf("policy-rc.d already exists with unexpected content; refusing to install packages without service-start suppression (inspect %s)", policy)
			}
		default:
			return err
		}
	}
	args := append(env, "apt-get", "install", "-y", "-q")
	args = append(args, keepConffiles...)
	args = append(args, "-o", AptLockTimeout,
		"-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30")
	args = append(args, a.missing...)
	out, code, err := sys.Exec("env", args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("apt-get install: exit %d %s", code, strings.TrimSpace(out))
	}
	return nil
}

// AptRepository is apt_repository with filename: the repository line, its
// spaces collapsed as the module writes it, alone in sources.list.d/<File>.list.
type AptRepository struct {
	Line, File string
	Mode       os.FileMode
	file       *File
}

func (a *AptRepository) Describe() string { return "apt repository " + a.File }

func (a *AptRepository) path() string { return "/etc/apt/sources.list.d/" + a.File + ".list" }

func (a *AptRepository) Check(sys *System) (Change, error) {
	a.file = &File{Path: a.path(), Content: []byte(strings.Join(strings.Fields(a.Line), " ") + "\n"),
		Owner: "root", Group: "root", Mode: a.Mode}
	return a.file.Check(sys)
}

func (a *AptRepository) Apply(sys *System, c Change) error { return a.file.Apply(sys, c) }

// GetURL is get_url with a sha256 checksum: download only when the file is
// missing or differs, and never keep a download that does not match.
type GetURL struct {
	URL, Dest    string
	SHA256       string
	Owner, Group string
	Mode         os.FileMode
	Client       *http.Client
}

func (g *GetURL) Describe() string { return "download " + g.Dest }

const maxDownloadBytes = 512 << 20

func (g *GetURL) validate() error {
	u, err := url.Parse(g.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("download URL must use HTTPS and have no embedded credentials")
	}
	hash, err := hex.DecodeString(g.SHA256)
	if err != nil || len(hash) != sha256.Size {
		return fmt.Errorf("download requires a SHA-256 checksum")
	}
	return nil
}

func (g *GetURL) Check(sys *System) (Change, error) {
	if err := g.validate(); err != nil {
		return Change{}, err
	}
	f, err := hostfile.OpenRegular(sys.Path(g.Dest))
	if errors.Is(err, os.ErrNotExist) {
		return Change{Needed: true, Summary: "download " + g.URL}, nil
	}
	if err != nil {
		return Change{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Change{}, err
	}
	if g.SHA256 != "" {
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(f, maxDownloadBytes+1))
		if err != nil {
			return Change{}, err
		}
		if n > maxDownloadBytes || !strings.EqualFold(hex.EncodeToString(sum.Sum(nil)), g.SHA256) {
			return Change{Needed: true, Summary: "checksum differs, download " + g.URL}, nil
		}
	}
	notes, err := attrNotes(sys, fi, g.Owner, g.Group, g.Mode)
	if err != nil {
		return Change{}, err
	}
	return Change{Needed: len(notes) > 0, Summary: strings.Join(notes, "; ")}, nil
}

func (g *GetURL) Apply(sys *System, _ Change) error {
	if err := g.validate(); err != nil {
		return err
	}
	client := http.Client{Timeout: 60 * time.Second}
	if g.Client != nil {
		client = *g.Client
	}
	redirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.User != nil {
			return fmt.Errorf("download redirect must use HTTPS and have no embedded credentials")
		}
		if redirect != nil {
			return redirect(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("too many download redirects")
		}
		return nil
	}
	resp, err := client.Get(g.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", g.URL, resp.StatusCode)
	}
	if resp.ContentLength > maxDownloadBytes {
		return fmt.Errorf("download exceeds the allowed size")
	}
	uid, gid, err := sys.ids(g.Owner, g.Group)
	if err != nil {
		return err
	}
	dest := sys.Path(g.Dest)
	dir, err := hostfile.OpenDirectory(filepath.Dir(dest), 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return hostfile.WriteAtomicWith(dir, filepath.Base(dest), g.Mode, uid, gid, func(w io.Writer) error {
		sum := sha256.New()
		n, err := io.Copy(io.MultiWriter(w, sum), io.LimitReader(resp.Body, maxDownloadBytes+1))
		if err != nil {
			return err
		}
		if n > maxDownloadBytes {
			return fmt.Errorf("download exceeds the allowed size")
		}
		if got := hex.EncodeToString(sum.Sum(nil)); g.SHA256 != "" && !strings.EqualFold(got, g.SHA256) {
			return fmt.Errorf("download %s: sha256 %s, want %s", g.URL, got, g.SHA256)
		}
		return nil
	})
}

// Group is the group module with state=present, with its gid when GID is
// set (an existing group with another gid is given this one).
type Group struct {
	Name   string
	GID    string
	System bool

	exists bool
}

func (g *Group) Describe() string { return "group " + g.Name }

func (g *Group) Check(sys *System) (Change, error) {
	out, code, err := sys.Exec("getent", "group", g.Name)
	if err != nil {
		return Change{}, err
	}
	g.exists = code == 0
	if !g.exists {
		return Change{Needed: true, Summary: "create"}, nil
	}
	fields := strings.Split(strings.TrimSpace(out), ":")
	if g.GID != "" && len(fields) > 2 && fields[2] != g.GID {
		return Change{Needed: true, Summary: "gid " + fields[2] + " -> " + g.GID}, nil
	}
	return Change{}, nil
}

func (g *Group) Apply(sys *System, _ Change) error {
	tool, args := "groupadd", []string{}
	if g.exists {
		tool = "groupmod"
	} else if g.System {
		args = append(args, "--system")
	}
	if g.GID != "" {
		args = append(args, "-g", g.GID)
	}
	args = append(args, g.Name)
	out, code, err := sys.Exec(tool, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s %s: exit %d %s", tool, g.Name, code, strings.TrimSpace(out))
	}
	return nil
}
