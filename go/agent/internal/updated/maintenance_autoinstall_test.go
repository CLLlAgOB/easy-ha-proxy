package updated

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeAttempt struct {
	results  []fakeResult
	rechecks []bool
}

type fakeResult struct {
	outcome string
	stale   bool
	err     error
}

func (f *fakeAttempt) run(recheck bool) (string, bool, error) {
	f.rechecks = append(f.rechecks, recheck)
	r := f.results[len(f.rechecks)-1]
	return r.outcome, r.stale, r.err
}

func quietDaemon(t *testing.T) (*Daemon, *time.Duration) {
	d := newTestDaemon(t)
	var slept time.Duration
	d.sleep = func(step time.Duration) { slept += step }
	return d, &slept
}

func TestAutoInstallChecksAgainWhenTheCandidateMoved(t *testing.T) {
	d, slept := quietDaemon(t)
	f := &fakeAttempt{results: []fakeResult{{"failed", true, nil}, {"failed", true, nil}, {"installed", false, nil}}}
	got, err := d.autoInstallWithRetry(f.run)
	if err != nil || got != "installed" {
		t.Fatalf("outcome %q %v, want installed", got, err)
	}
	if want := []bool{false, true, true}; !equalBools(f.rechecks, want) {
		t.Fatalf("rechecks %v, want %v (every retry checks again)", f.rechecks, want)
	}
	if *slept != 2*autoInstallRetryDelay {
		t.Fatalf("paused %v, want %v", *slept, 2*autoInstallRetryDelay)
	}
}

func TestAutoInstallGivesUpAfterTheLastAttempt(t *testing.T) {
	d, _ := quietDaemon(t)
	results := make([]fakeResult, autoInstallAttempts)
	for i := range results {
		results[i] = fakeResult{"failed", true, nil}
	}
	f := &fakeAttempt{results: results}
	got, err := d.autoInstallWithRetry(f.run)
	if err != nil || got != "failed" || len(f.rechecks) != autoInstallAttempts {
		t.Fatalf("outcome %q %v after %d attempts", got, err, len(f.rechecks))
	}
}

func TestAutoInstallDoesNotRetryOtherOutcomes(t *testing.T) {
	for _, r := range []fakeResult{{"failed", false, nil}, {"refused", false, nil}, {"deferred", false, nil},
		{"installed", false, nil}, {"", true, errors.New("disk")}} {
		d, slept := quietDaemon(t)
		f := &fakeAttempt{results: []fakeResult{r}}
		got, err := d.autoInstallWithRetry(f.run)
		if len(f.rechecks) != 1 || *slept != 0 || got != r.outcome || err != r.err {
			t.Fatalf("%+v: %d attempts, paused %v, got %q %v", r, len(f.rechecks), *slept, got, err)
		}
	}
}

func TestAutoInstallStopsRetryingOnShutdown(t *testing.T) {
	d, _ := quietDaemon(t)
	d.sleep = func(time.Duration) { d.requestShutdown() }
	f := &fakeAttempt{results: []fakeResult{{"failed", true, nil}, {"installed", false, nil}}}
	got, _ := d.autoInstallWithRetry(f.run)
	if got != "failed" || len(f.rechecks) != 1 {
		t.Fatalf("outcome %q after %d attempts; a stop must end the retries", got, len(f.rechecks))
	}
}

func TestFailedJobKeepsItsCodeForTheRetry(t *testing.T) {
	d := newTestDaemon(t)
	for _, c := range []struct {
		err  error
		want string
	}{{uErr("stale_plan", "the update candidate changed for os; check again"), "stale_plan"}, {errors.New("plain"), ""}} {
		job, err := d.newJob("apply", map[string]any{"components": []any{"os"}, "scheduled": true})
		if err != nil {
			t.Fatal(err)
		}
		id := job["id"].(string)
		d.finishFailed(id, c.err, "", false)
		if got := d.jobErrorCode(id); got != c.want {
			t.Fatalf("%v: code %q, want %q", c.err, got, c.want)
		}
		if pub, _ := d.loadJob(id, false); pub["error_code"] != nil {
			t.Fatalf("the code must stay out of the public job: %v", pub)
		}
	}
}

func planWith(components ...map[string]any) map[string]any {
	list := []any{}
	for _, c := range components {
		list = append(list, c)
	}
	return map[string]any{"components": list}
}

func TestUnifiedSelectionSkipsAnUnverifiedOSPlan(t *testing.T) {
	daemons := map[string]any{"id": "daemons", "state": "available", "actionable": true}
	osAvailable := map[string]any{"id": "os", "state": "available", "actionable": true}
	osUnknown := map[string]any{"id": "os", "state": "unknown", "actionable": false}

	got, skipped := unifiedAutoSelection(planWith(daemons, osAvailable))
	if skipped || strings.Join(got, ",") != "daemons,os" {
		t.Fatalf("verified plan: %v skipped=%v", got, skipped)
	}
	got, skipped = unifiedAutoSelection(planWith(daemons, osUnknown))
	if !skipped || strings.Join(got, ",") != "daemons" {
		t.Fatalf("unverified OS plan must keep the project's updates: %v skipped=%v", got, skipped)
	}
	got, skipped = unifiedAutoSelection(planWith(osUnknown))
	if !skipped || len(got) != 0 {
		t.Fatalf("nothing but an unverified OS plan: %v skipped=%v", got, skipped)
	}
	got, skipped = unifiedAutoSelection(planWith(daemons, map[string]any{"id": "os", "state": "current"}))
	if skipped || strings.Join(got, ",") != "daemons" {
		t.Fatalf("current OS: %v skipped=%v", got, skipped)
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
