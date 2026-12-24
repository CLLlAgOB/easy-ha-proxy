package backupd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func copyName(day, id, gateway string) string {
	name := remotePrefix + day + "-032000-" + strings.Repeat(id, 32)
	if gateway != "" {
		name += "-gw" + gateway
	}
	return name + ArchiveSuffix
}

func TestRetentionNeverRemovesTheCopyJustUploaded(t *testing.T) {
	// Saved by a release that accepted 0/0/0.
	none := map[string]any{"keep_daily": 0.0, "keep_weekly": 0.0, "keep_monthly": 0.0}
	older, uploaded := copyName("20261223", "a", "aaaaaaaaaaaa"), copyName("20261224", "b", "aaaaaaaaaaaa")
	if got := retentionVictims([]string{older, uploaded}, none, uploaded, "aaaaaaaaaaaa"); !slices.Equal(got, []string{older}) {
		t.Fatalf("victims %v", got)
	}
	// An old backup sent by hand is older than anything the policy keeps.
	one := map[string]any{"keep_daily": 1.0, "keep_weekly": 0.0, "keep_monthly": 0.0}
	if got := retentionVictims([]string{older, uploaded}, one, older, "aaaaaaaaaaaa"); len(got) != 0 {
		t.Fatalf("victims %v", got)
	}
}

func TestRetentionLeavesCopiesOfOtherGateways(t *testing.T) {
	const mine, other = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	one := map[string]any{"keep_daily": 1.0, "keep_weekly": 0.0, "keep_monthly": 0.0}
	untagged := copyName("20261221", "1", "")
	old, last := copyName("20261223", "2", mine), copyName("20261224", "3", mine)
	theirs := []string{copyName("20261222", "4", other), copyName("20261224", "5", other)}

	// Alone in the folder: copies from before the tag belong to the same chain.
	if got := retentionVictims([]string{untagged, old, last}, one, last, mine); !slices.Equal(got, []string{untagged, old}) {
		t.Fatalf("alone: victims %v", got)
	}
	// Shared: only this gateway's own tagged copies.
	if got := retentionVictims(append([]string{untagged, old, last}, theirs...), one, last, mine); !slices.Equal(got, []string{old}) {
		t.Fatalf("shared: victims %v", got)
	}
	// A host without a machine id does not touch tagged copies.
	if got := retentionVictims(append([]string{untagged}, theirs...), one, "", ""); len(got) != 0 {
		t.Fatalf("no tag: victims %v", got)
	}
}

func TestRetentionOfNothingIsRefused(t *testing.T) {
	if _, _, _, err := keepCounts(map[string]any{"keep_daily": 0.0, "keep_weekly": 0.0, "keep_monthly": 0.0}); err == nil ||
		err.Error() != "keep at least one daily, weekly or monthly copy" {
		t.Fatalf("got %v", err)
	}
	if d, w, m, err := keepCounts(map[string]any{"keep_daily": 0.0, "keep_weekly": 0.0, "keep_monthly": 1.0}); err != nil || d+w != 0 || m != 1 {
		t.Fatalf("got %d %d %d %v", d, w, m, err)
	}
	if d, w, m, err := keepCounts(map[string]any{}); err != nil || d != 7 || w != 4 || m != 6 {
		t.Fatalf("defaults: %d %d %d %v", d, w, m, err)
	}
}

func TestRemoteNameCarriesTheGateway(t *testing.T) {
	id := filepath.Join(t.TempDir(), "machine-id")
	d := NewDaemon(Options{SpoolRoot: t.TempDir(), MachineIDPath: id})
	backup := strings.Repeat("c", 32)
	if name := d.remoteArchiveName(backup, "/missing"); remoteGatewayRe.MatchString(name) || !remoteDateRe.MatchString(name) {
		t.Fatalf("without a machine id: %s", name)
	}
	machine := strings.Repeat("0123456789abcdef", 2)
	if err := os.WriteFile(id, []byte(machine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := d.remoteArchiveName(backup, "/missing")
	if m := remoteGatewayRe.FindStringSubmatch(name); m == nil || m[1] != d.gatewayTag() || !remoteDateRe.MatchString(name) ||
		strings.Contains(name, machine[:12]) {
		t.Fatalf("with a machine id: %s", name)
	}
	if got := archiveNamesFrom([]string{"/srv/" + name, name + ".sha256"}); !slices.Equal(got, []string{name}) {
		t.Fatalf("listing: %v", got)
	}
}
