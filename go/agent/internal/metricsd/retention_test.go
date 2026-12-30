package metricsd

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func openTestDatabase(t *testing.T) *Database {
	t.Helper()
	db, err := OpenDatabase(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func number(t *testing.T, db *Database, query string, args ...any) int64 {
	t.Helper()
	rows, err := db.queryAll(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	return i64(rows[0][0])
}

// fill writes count rows of 100 requests, one every step seconds.
func fill(t *testing.T, db *Database, table string, from, step int64, count int, id int64) {
	t.Helper()
	err := db.tx(func(tx *sql.Tx) error {
		stmt, err := tx.Prepare("INSERT OR REPLACE INTO " + table + " (bucket_ts, object_id, samples, requests, bytes_in) VALUES (?, ?, 6, 100, 1000)")
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i := range count {
			if _, err := stmt.Exec(from+int64(i)*step, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func objectID(t *testing.T, db *Database, kind, proxy, server string) int64 {
	t.Helper()
	id, err := db.ObjectID(kind, proxy, server, 1)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var retentionTestConfig = Config{AutoReduceRetention: true, HasReservedFreeBytes: true, WALSoftLimitBytes: 64 * mib,
	RetentionOneMinuteDays: 7, RetentionOneMinuteServerHours: 24, RetentionOneHourDays: 365, PollIntervalSeconds: 10}

// Something else fills the disk: the small database keeps its history, for
// however long that lasts, and only stops writing at the reserve.
func TestAFullDiskDoesNotTrimASmallDatabase(t *testing.T) {
	db := openTestDatabase(t)
	now := utcNow()
	id := objectID(t, db, "backend", "be_a", "")
	fill(t, db, "metric_1h", now-now%hourSeconds-300*86400, 86400, 300, id)
	guard := newStorageGuard(retentionTestConfig, db, nil)
	free := guard.measure().FilesystemFreeBytes
	for _, reserve := range []int64{free * 10 / 12, free * 2} {
		guard.cfg.ReservedFreeBytes = reserve
		for range 4 * pressurePassesPerStep {
			status, actions := guard.enforce(now)
			if status.State != statePressure && status.State != stateCritical {
				t.Fatalf("state %s", status.State)
			}
			for _, action := range actions {
				if action != "paused" {
					t.Fatalf("%s with a disk that something else fills", action)
				}
			}
		}
	}
	if rows := number(t, db, "SELECT COUNT(*) FROM metric_1h"); rows != 300 {
		t.Fatalf("%d hourly rows are left", rows)
	}
	guard.cfg.ReservedFreeBytes = 1
	if status, _ := guard.enforce(now); status.State != stateNormal || guard.writesPaused {
		t.Fatalf("after the disk has room again: %s, paused %v", status.State, guard.writesPaused)
	}
}

// The database itself is at its limit: one step after three passes, and as
// soon as that is enough no further one.
func TestPressureTrimsOneStepAtATime(t *testing.T) {
	db := openTestDatabase(t)
	now := utcNow()
	for _, proxy := range []string{"a", "b", "c"} {
		fill(t, db, "metric_1h", now-now%hourSeconds-360*86400, 4*hourSeconds, 360*6, objectID(t, db, "backend", proxy, ""))
	}
	db.checkpoint(true)
	cfg := retentionTestConfig
	cfg.HasMaxDatabaseBytes, cfg.MaxDatabaseBytes, cfg.ReservedFreeBytes = true, fileSize(db.Path), 1
	guard := newStorageGuard(cfg, db, nil)
	oldest := func() int64 { return (now - number(t, db, "SELECT MIN(bucket_ts) FROM metric_1h")) / 86400 }
	for pass := 1; pass < pressurePassesPerStep; pass++ {
		if status, _ := guard.enforce(now); status.State != stateCritical || !guard.writesPaused || oldest() < 359 {
			t.Fatalf("pass %d: %s, oldest hour %d days", pass, status.State, oldest())
		}
	}
	status, _ := guard.enforce(now)
	if oldest() < 179 || oldest() > 181 {
		t.Fatalf("after the first step: %s, level %d, oldest hour %d days", status.State, guard.pressureLevel, oldest())
	}
	if status.State != stateNormal || guard.writesPaused {
		t.Fatalf("the file did not shrink: %s, %d of %d bytes", status.State, status.TotalBytes, status.MaxDatabaseBytes)
	}
	for range 2 * pressurePassesPerStep {
		guard.enforce(now)
	}
	if oldest() < 179 {
		t.Fatalf("trimmed further without pressure: %d days", oldest())
	}

	// A limit no step can meet: they come one by one to the last.
	guard.cfg.MaxDatabaseBytes = 1
	for pass := range 3 * pressurePassesPerStep {
		guard.enforce(now)
		if want := (pass + 1) / pressurePassesPerStep; guard.pressureLevel != want {
			t.Fatalf("pass %d: level %d, want %d", pass+1, guard.pressureLevel, want)
		}
	}
	if oldest() > 31 {
		t.Fatalf("oldest hour after the last step: %d days", oldest())
	}
}

// A server that has been up for longer than the retention is still known to
// be up, and older changes than the last one go.
func TestRetentionKeepsTheLastKnownState(t *testing.T) {
	db := openTestDatabase(t)
	now := utcNow()
	id := objectID(t, db, "server", "be_a", "s1")
	for i, state := range []string{"DOWN", "UP"} {
		if err := db.recordStateChange(id, "", state, now-int64(50-i)*86400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.applyRetention(now, now, now-30*86400); err != nil {
		t.Fatal(err)
	}
	if n := number(t, db, "SELECT COUNT(*) FROM server_state_events"); n != 1 || db.loadLastStates()[id] != "UP" {
		t.Fatalf("%d changes are left, last state %q", n, db.loadLastStates()[id])
	}
	timeline, err := db.stateTimeline("", now-86400, now)
	if err != nil || len(timeline.Value("objects").([]any)) != 1 {
		t.Fatalf("the server is gone from the availability page: %v %v", timeline, err)
	}
}

// A period of a day or less from before the minute rows is read from the
// hourly ones; a recent one stays exact.
func TestAShortPeriodAfterMinuteRowsAreGone(t *testing.T) {
	db := openTestDatabase(t)
	now := utcNow()
	now -= now % hourSeconds
	backend, server := objectID(t, db, "backend", "be_a", ""), objectID(t, db, "server", "be_a", "s1")
	for _, id := range []int64{backend, server} {
		fill(t, db, "metric_1m", now-12*86400, 600, 12*144, id)
	}
	if _, err := db.rollupHours(now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.applyRetention(now-7*86400, now-86400, now-365*86400); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name            string
		since, until    int64
		source          string
		requests, bytes int64 // bytes: of the server, 0 when it has no row
	}{
		{"a day, ten days ago", now - 10*86400, now - 9*86400, "metric_1h", 14400, 144000},
		{"ten minutes, ten days ago", now - 10*86400 + 600, now - 10*86400 + 1200, "metric_1h", 600, 6000},
		{"a day, two days ago", now - 3*86400, now - 2*86400, "metric_1m", 14400, 144000},
		{"the last day", now - 86400, now, "metric_1m", 14400, 144000},
		{"the last day, a minute before an hour", now - 86400 - 60, now - 60, "metric_1m", 14400, 144000},
		{"ten minutes, yesterday", now - 80000, now - 80000 + 600, "metric_1m", 100, 1000},
	} {
		totals, err := db.totals("be_a", c.since, c.until)
		if err != nil {
			t.Fatal(err)
		}
		series, err := db.series("requests", "be_a", c.since, c.until, false)
		if err != nil {
			t.Fatal(err)
		}
		servers, err := db.serverTotals(c.since, c.until)
		if err != nil {
			t.Fatal(err)
		}
		if totals.Value("requests") != c.requests || series.Value("source") != c.source || len(series.Value("points").([]any)) == 0 {
			t.Errorf("%s: %v requests from %v, points %v", c.name, totals.Value("requests"), series.Value("source"), series.Value("points"))
		}
		list := servers.Value("servers").([]any)
		if len(list) != 1 || list[0].(*OMap).Value("bytes_in") != c.bytes {
			t.Errorf("%s: servers %v", c.name, list)
		}
	}
}

// The collector was stopped for a while: nothing was deleted, so the period
// keeps its minute rows.
func TestAGapInTheMinuteRowsIsNotRetention(t *testing.T) {
	db := openTestDatabase(t)
	hour := int64(1_800_000_000) / hourSeconds * hourSeconds
	id := objectID(t, db, "backend", "be_a", "")
	fill(t, db, "metric_1m", hour, 60, 30, id)
	fill(t, db, "metric_1m", hour+4*hourSeconds, 60, 60, id)
	if _, err := db.rollupHours(hour + 5*hourSeconds); err != nil {
		t.Fatal(err)
	}
	if table, _, _, _ := db.resolution(hour+2400, hour+2400+86400, false); table != "metric_1m" {
		t.Fatalf("read from %s", table)
	}
}

func TestVacuumFreesWhatItIsAsked(t *testing.T) {
	db := openTestDatabase(t)
	fill(t, db, "metric_1m", 60, 60, 6000, objectID(t, db, "backend", "be_a", ""))
	if _, err := db.applyRetention(1<<40, 1<<40, 0); err != nil {
		t.Fatal(err)
	}
	before := number(t, db, "PRAGMA freelist_count")
	db.incrementalVacuum(50)
	if after := number(t, db, "PRAGMA freelist_count"); before < 100 || before-after < 50 {
		t.Fatalf("free pages %d -> %d", before, after)
	}
}

// The rate is over the period that was read, and the answer names that one.
func TestTheRateOfAShortPeriodAfterMinuteRowsAreGone(t *testing.T) {
	db := openTestDatabase(t)
	now := utcNow()
	now -= now % hourSeconds
	fill(t, db, "metric_1m", now-12*86400, 60, 12*1440, objectID(t, db, "backend", "be_a", ""))
	if _, err := db.rollupHours(now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.applyRetention(now-7*86400, now-86400, now-365*86400); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Collector: NewCollector(Config{PollIntervalSeconds: 10}, db, nil), DB: db}
	old, recent := now-10*86400, now-2*86400
	for _, c := range []struct{ since, until, from, to int64 }{
		{recent + 600, recent + 1200, recent + 600, recent + 1200},
		{old + 600, old + 1200, old, old + 3600},
		{old + 3000, old + 4200, old, old + 7200},
		{old + 600, old + 600 + 86400, old, old + 90000},
	} {
		for _, path := range []string{"summary", "backends"} {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/metrics/%s?since=%d&until=%d&site=be_a", path, c.since, c.until), nil))
			var got struct {
				Since, Until int64
				Seconds      int64   `json:"range_seconds"`
				Rate         float64 `json:"requests_per_second"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Since != c.from || got.Until != c.to {
				t.Errorf("%s of %d-%d: %v %s", path, c.since, c.until, err, rec.Body)
			}
			if path == "summary" && (got.Seconds != c.to-c.from || got.Rate != 1.667) {
				t.Errorf("%d-%d: %v requests a second over %d s", c.since, c.until, got.Rate, got.Seconds)
			}
		}
	}
}
