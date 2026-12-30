package backupd

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeBucket pages its listing the way S3 does: 1000 keys, lowest first.
type fakeBucket struct {
	mu               sync.Mutex
	keys             map[string]bool
	noList, noDelete bool
}

func (b *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, _ = io.Copy(io.Discard, r.Body)
	key := strings.TrimPrefix(r.URL.Path, "/backups/")
	query := r.URL.Query()
	switch {
	case r.Method == http.MethodPut:
		b.keys[key] = true
	case r.Method == http.MethodDelete && b.noDelete, r.Method == http.MethodGet && b.noList:
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
	case r.Method == http.MethodDelete:
		delete(b.keys, key)
		w.WriteHeader(http.StatusNoContent)
	case !strings.HasSuffix(query.Get("prefix"), remotePrefix):
		w.WriteHeader(http.StatusBadRequest) // it would read every other file's name
	default:
		found := []string{}
		after := strings.TrimPrefix(query.Get("continuation-token"), "a&b/")
		for k := range b.keys {
			if strings.HasPrefix(k, query.Get("prefix")) && k > after {
				found = append(found, k)
			}
		}
		sort.Strings(found)
		if len(found) > 1000 {
			found = found[:1000]
			fmt.Fprintf(w, "<IsTruncated>true</IsTruncated><NextContinuationToken>a&amp;b/%s</NextContinuationToken>", found[999])
		}
		for _, k := range found {
			fmt.Fprintf(w, "<Contents><Key>%s</Key></Contents>", k)
		}
	}
}

func (b *fakeBucket) copies() (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.keys {
		if strings.Contains(k, remotePrefix) && strings.HasSuffix(k, ArchiveSuffix) {
			n++
		}
	}
	return n
}

func TestS3RetentionSeesEveryCopyOrSaysWhyNot(t *testing.T) {
	address := ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && s3AddressError(n.IP, true) == nil {
			address = n.IP.String()
			break
		}
	}
	if address == "" {
		t.Skip("this machine has only loopback addresses")
	}
	id := strings.Repeat("a", 32)
	for _, c := range []struct {
		name, prefix     string
		foreign, others  int
		noList, noDelete bool
		left             int
		warning          string
	}{
		{name: "other files sort first", foreign: 1200, left: 1},
		{name: "a folder", prefix: "gw", foreign: 3, left: 1},
		{name: "another gateway keeps many", others: 700, left: 701},
		{name: "no right to list", noList: true, left: 21,
			warning: "older copies were not removed: the listing failed (403): AccessDenied"},
		{name: "no right to delete", noDelete: true, left: 21,
			warning: "older copies were not removed: the deletion failed (403): AccessDenied"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newTestDaemon(t)
			d.Opts.MachineIDPath = filepath.Join(t.TempDir(), "machine-id")
			if err := os.WriteFile(d.Opts.MachineIDPath, []byte(strings.Repeat("b", 32)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			b := &fakeBucket{keys: map[string]bool{}, noList: c.noList, noDelete: c.noDelete}
			folder := ""
			if c.prefix != "" {
				folder = c.prefix + "/"
			}
			for i := range c.foreign {
				b.keys[fmt.Sprintf("%sdata/%04d", folder, i)] = true
			}
			add := func(name string) { b.keys[folder+name], b.keys[folder+name+".sha256"] = true, true }
			// The other gateway's copies are the older ones, so they fill the first page.
			for i := range c.others {
				add(fmt.Sprintf("%s20240101-%06d-%s-gwffffffffffff%s", remotePrefix, i, strings.Repeat("c", 32), ArchiveSuffix))
			}
			for i := range 20 {
				add(copyName(fmt.Sprintf("202501%02d", i+1), "d", d.gatewayTag()))
			}
			listener, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
			if err != nil {
				t.Skip(err)
			}
			storage := &http.Server{Handler: b}
			go func() { _ = storage.Serve(listener) }()
			defer storage.Close()
			mustCall(t, d, map[string]any{"action": "destination_save", "name": "cloud", "type": "s3", "prefix": c.prefix,
				"endpoint": "http://" + listener.Addr().String(), "bucket": "backups", "access_key": "TESTKEY", "secret_key": "made-up",
				"allow_insecure": true, "allow_private": true, "keep_daily": 1.0, "keep_weekly": 0.0, "keep_monthly": 0.0})
			if err := os.WriteFile(d.backupArchivePath(id), []byte("archive"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := d.uploadBackup(map[string]any{"backup_id": id, "destination": "cloud"})
			if err != nil || out["ok"] != true || pyStr(out["warning"]) != c.warning {
				t.Fatalf("upload: %v %v", out, err)
			}
			if got := b.copies(); got != c.left {
				t.Fatalf("%d copies left, want %d", got, c.left)
			}
		})
	}
}

// fakeSFTP keeps the "remote" folder in $PWD/far and answers a batch from
// stdin; a refused "-rm" does not change the exit code, as with OpenSSH.
const fakeSFTP = `#!/bin/bash
cd "$(dirname "$0")/far" || exit 1
while read -r verb one two; do
  eval "one=$one two=$two"
  one=${one#/srv/} two=${two#/srv/}
  case "$verb" in
    put) cp "$one" "$two";;
    rename) mv "$one" "$two";;
    ls) [ -e ../no-list ] && { echo "Permission denied" >&2; exit 1; }; ls -1;;
    -rm) if [ -e ../no-delete ]; then echo "Permission denied" >&2; else rm -f "$one"; fi;;
  esac
done
exit 0
`

func TestSFTPRetentionSaysWhenItCouldNotRemove(t *testing.T) {
	for refusal, warning := range map[string]string{
		"":          "",
		"no-list":   "older copies were not removed: the folder cannot be listed: Permission denied",
		"no-delete": "older copies were not removed: the server refused to delete them",
	} {
		t.Run(refusal, func(t *testing.T) {
			d := newTestDaemon(t)
			dir := t.TempDir()
			d.sftp = filepath.Join(dir, "sftp")
			if err := os.WriteFile(d.sftp, []byte(fakeSFTP), 0o700); err != nil {
				t.Fatal(err)
			}
			old := copyName("20250101", "d", d.gatewayTag())
			if err := os.Mkdir(filepath.Join(dir, "far"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{filepath.Join("far", old), refusal} {
				if name != "" {
					if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			archive := filepath.Join(dir, "archive")
			if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
				t.Fatal(err)
			}
			record := map[string]any{"name": "nas", "type": "sftp", "host": "192.0.2.10", "port": 22.0, "user": "backup",
				"path": "/srv", "verify": "transfer", "keep_daily": 1.0}
			remote := copyName("20250202", "e", d.gatewayTag())
			out, err := d.uploadSFTPBackup(record, strings.Repeat("e", 32), archive, remote, strings.Repeat("0", 64), 7)
			if err != nil || out["ok"] != true || pyStr(out["warning"]) != warning {
				t.Fatalf("upload: %v %v", out, err)
			}
			pruned := out["pruned"].([]string)
			if refusal == "" && !slices.Equal(pruned, []string{old}) || refusal != "" && len(pruned) != 0 {
				t.Fatalf("pruned %v", pruned)
			}
		})
	}
}
