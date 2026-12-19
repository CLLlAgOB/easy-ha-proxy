package tools

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"modernc.org/sqlite"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// Authelia's SQLite database is copied before a different Authelia image runs
// on it. A new Authelia version migrates its storage schema on first start,
// and there is no way back: the old version refuses a newer schema. The only
// rollback is the database as it was, so the installer takes this copy just
// before the stack is recreated on a different image.
//
// The copy is taken through SQLite's online backup API, so Authelia keeps
// running and the copy is consistent even mid-write. It is integrity-checked,
// written under a temporary name and renamed into place, readable by root
// only. Only the newest keep copies made here are kept.

const (
	autheliaDBPrefix = "authelia-db-"
	autheliaDBSuffix = ".sqlite3"
)

var autheliaDBLabel = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// backupper is the modernc driver connection's online backup.
type backupper interface {
	NewBackup(dstURI string) (*sqlite.Backup, error)
}

func readOnlyURI(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?mode=ro"
}

// CopyAutheliaDB copies source into directory and returns the copy's path,
// or "" when there is no database to copy. An error means no verified copy
// exists and the caller must not let the new image start.
func CopyAutheliaDB(source, directory, label string, keep int) (string, error) {
	if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if err := checkSQLiteFiles(source); err != nil {
		return "", err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	stamp := now.Format("20060102T150405") + fmt.Sprintf("%06dZ", now.Nanosecond()/1000)
	safe := autheliaDBLabel.ReplaceAllString(label, "_")
	if len(safe) > 80 {
		safe = safe[:80]
	}
	if safe == "" {
		safe = "unknown"
	}
	target := filepath.Join(directory, autheliaDBPrefix+stamp+"-"+safe+autheliaDBSuffix)
	partial := target + ".partial"
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	f.Close()
	if err := copyAsAuthelia(source, partial); err != nil {
		os.Remove(partial)
		return "", err
	}
	if err := os.Chmod(partial, 0o600); err != nil {
		os.Remove(partial)
		return "", err
	}
	if err := syncFile(partial); err != nil {
		os.Remove(partial)
		return "", err
	}
	if err := os.Rename(partial, target); err != nil {
		os.Remove(partial)
		return "", err
	}
	_ = syncFile(directory)
	pruneAutheliaDB(directory, keep)
	return target, nil
}

func checkSQLiteFiles(source string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		path := source + suffix
		info, err := os.Lstat(path)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("SQLite input is not a regular file: %s", path)
		}
	}
	return nil
}

func copyAsAuthelia(source, partial string) error {
	if os.Geteuid() != 0 {
		return CopyAutheliaDBWorker(source, partial)
	}
	account, err := user.Lookup("authelia")
	if err != nil {
		return err
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return fmt.Errorf("invalid unprivileged Authelia account")
	}
	directory, err := os.MkdirTemp("/tmp", "ehp-sqlite-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	if err := os.Chown(directory, int(uid), int(gid)); err != nil {
		return err
	}
	staged := filepath.Join(directory, "copy.sqlite3")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "authelia-db-worker", source, staged)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Authelia SQLite backup worker: %w: %s", err, strings.TrimSpace(string(output)))
	}
	in, err := hostfile.OpenRegular(staged)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(partial, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return verifyDatabase(partial)
}

// CopyAutheliaDBWorker runs the online backup under unprivileged credentials.
func CopyAutheliaDBWorker(source, partial string) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("SQLite backup worker requires unprivileged credentials")
	}
	if err := checkSQLiteFiles(source); err != nil {
		return err
	}

	ctx := context.Background()
	origin, err := sql.Open("sqlite", readOnlyURI(source))
	if err != nil {
		return err
	}
	defer origin.Close()
	conn, err := origin.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = 30000"); err != nil {
		return err
	}
	err = conn.Raw(func(driverConn any) error {
		b, ok := driverConn.(backupper)
		if !ok {
			return errors.New("the SQLite driver has no online backup")
		}
		backup, err := b.NewBackup(partial)
		if err != nil {
			return err
		}
		for {
			more, err := backup.Step(256)
			if err != nil {
				backup.Finish()
				return err
			}
			if !more {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return backup.Finish()
	})
	if err != nil {
		return err
	}
	return verifyDatabase(partial)
}

func verifyDatabase(partial string) error {
	check, err := sql.Open("sqlite", readOnlyURI(partial))
	if err != nil {
		return err
	}
	defer check.Close()
	var result string
	if err := check.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("the copy failed its integrity check: %q", result)
	}
	return nil
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func pruneAutheliaDB(directory string, keep int) {
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	var copies []string
	for _, e := range entries {
		name := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(name, autheliaDBPrefix) && strings.HasSuffix(name, autheliaDBSuffix) {
			copies = append(copies, name)
		}
	}
	sort.Strings(copies)
	for len(copies) > keep {
		os.Remove(filepath.Join(directory, copies[0]))
		copies = copies[1:]
	}
}
