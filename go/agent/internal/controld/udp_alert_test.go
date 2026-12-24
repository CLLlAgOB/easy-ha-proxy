package controld

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

type udpAlertSink struct{ obs []alerts.Observation }

func (s *udpAlertSink) Enabled() bool { return true }
func (s *udpAlertSink) Observe(_ context.Context, o alerts.Observation) bool {
	s.obs = append(s.obs, o)
	return true
}

// The report says which side the forward is on, comes often enough on the
// backup for alertd's delay to run out, and a forward that is gone is closed
// without a claim that it works again.
func TestUDPFailoverReports(t *testing.T) {
	sink := &udpAlertSink{}
	dir := t.TempDir()
	d := NewDaemon(Options{UDPConfig: filepath.Join(dir, "udp.yml"), UDPFailoverState: filepath.Join(dir, "state.json")})
	d.alerts = sink
	f := d.failover
	last := func() alerts.Observation { return sink.obs[len(sink.obs)-1] }

	f.report("dns", true, "why", 1000, true)
	for now := 1005.0; now <= 1300; now += 5 {
		f.report("dns", true, "why", now, false)
	}
	if n := len(sink.obs); n != 6 {
		t.Fatalf("%d reports in five minutes on the backup, want one a minute", n)
	}
	if o := last(); !*o.Active || o.Summary != "UDP forward dns runs on its backup backend" || o.Detail != "why" {
		t.Fatalf("on the backup: %+v", o)
	}
	f.report("dns", false, "", 1301, true)
	if o := last(); *o.Active || o.Summary != "UDP forward dns works through its main backend again" {
		t.Fatalf("back on the main backend: %+v", o)
	}
	sink.obs = nil
	for now := 1305.0; now <= 1600; now += 5 {
		f.report("dns", false, "", now, false)
	}
	if len(sink.obs) != 0 {
		t.Fatalf("a healthy forward is reported every five minutes: %+v", sink.obs)
	}

	f.state["dns"], f.order = &failoverEntry{Active: "backup"}, []string{"dns"}
	f.tick(1700)
	if len(sink.obs) != 1 || !last().Retired || last().Subject != "dns" {
		t.Fatalf("a removed forward: %+v", sink.obs)
	}
}
