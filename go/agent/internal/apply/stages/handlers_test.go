package stages

import (
	"slices"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func TestHeldHandlerRunsOnceAtTheNextFlush(t *testing.T) {
	run := engine.NewRun(engine.Apply, &engine.System{Root: t.TempDir()}, nil)
	var ran []string
	record := func(h Part) error {
		ran = append(ran, h.File)
		if h.File == validateHaproxy {
			run.Notify(applyHaproxy)
		}
		return nil
	}
	run.Notify(recordAppliedHAProxy, validateHaproxy)
	if err := flushHandlers(run, recordAppliedHAProxy, record); err != nil {
		t.Fatal(err)
	}
	if want := []string{validateHaproxy, applyHaproxy}; !slices.Equal(ran, want) {
		t.Fatalf("early flush ran %v, want %v", ran, want)
	}
	if got := run.Notified(); !slices.Equal(got, []string{recordAppliedHAProxy}) {
		t.Fatalf("left for the next flush: %v", got)
	}
	ran = nil
	if err := flushHandlers(run, "", record); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ran, []string{recordAppliedHAProxy}) || len(run.Notified()) != 0 {
		t.Fatalf("last flush ran %v, left %v", ran, run.Notified())
	}
}

func TestFlushRefusesAnUnknownHandler(t *testing.T) {
	run := engine.NewRun(engine.Apply, &engine.System{Root: t.TempDir()}, nil)
	run.Notify("no such handler")
	if err := flushHandlers(run, recordAppliedHAProxy, func(Part) error { return nil }); err == nil {
		t.Fatal("an unknown handler was accepted")
	}
}
