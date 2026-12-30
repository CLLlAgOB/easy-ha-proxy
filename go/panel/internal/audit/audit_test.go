package audit

import (
	"context"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"easy-ha-proxy/panel/shared/pycompat"
)

func rowsOf(t *testing.T, l *AuditLog) any {
	t.Helper()
	return l.Stats().Value("rows")
}

func TestOldEventsLeaveTheChangeLogAtStartAndOnceADay(t *testing.T) {
	l := New(filepath.Join(t.TempDir(), "audit", "audit.db"))
	record := func(daysAgo int) {
		t.Helper()
		if !l.Record("site.save", AuditEntry{ObjectType: "site", ObjectID: "app"}) {
			t.Fatal("not recorded")
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if _, err := l.connect().Exec("UPDATE audit_events SET ts = ? WHERE id = (SELECT max(id) FROM audit_events)",
			time.Now().Unix()-int64(daysAgo)*86400); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		defer func() { l.mu.Lock(); l.dropConnection(); l.mu.Unlock() }()
		record(3 * 365)
		record(1)
		record(364)
		ctx, cancel := context.WithCancel(t.Context())
		l.StartRetention(ctx)
		synctest.Wait()
		if n := rowsOf(t, l); !pycompat.Equal(n, int64(2)) {
			t.Fatalf("%v events after the start, want the two recent ones", n)
		}
		time.Sleep(49 * time.Hour)
		synctest.Wait()
		if n := rowsOf(t, l); !pycompat.Equal(n, int64(1)) {
			t.Fatalf("%v events two days later, want one", n)
		}
		// Test fails with a deadlock if the loop outlives its context.
		cancel()
		synctest.Wait()
	})
}
