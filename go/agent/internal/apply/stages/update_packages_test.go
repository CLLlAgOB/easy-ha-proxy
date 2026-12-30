package stages

import (
	"slices"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func TestAptUpgradeSeesEveryNumberOfPackages(t *testing.T) {
	for summary, wanted := range map[string]bool{
		"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.":   false,
		"1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.":   true,
		"10 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.":  true,
		"100 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.": true,
		"0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.":   true,
	} {
		sys := &engine.System{Exec: func(string, ...string) (string, int, error) {
			return "Reading package lists...\nBuilding dependency tree...\n" + summary + "\n", 0, nil
		}}
		change, err := AptUpgrade{}.Check(sys)
		if err != nil || change.Needed != wanted {
			t.Errorf("%s: upgrade needed=%v err=%v, want %v", summary, change.Needed, err, wanted)
		}
	}
}

// The guard downloads and installs for up to 90 minutes each and then waits
// for the containers: cut short, it leaves them stopped.
func TestTheUpgradeGuardGetsMoreTimeThanItAllowsItself(t *testing.T) {
	var limit time.Duration
	sys := &engine.System{
		Exec: func(string, ...string) (string, int, error) {
			t.Error("the guard ran with the usual limit")
			return "", 0, nil
		},
		ExecLimit: func(l time.Duration, _ string, args ...string) (string, int, error) {
			if slices.Contains(args, "os-upgrade-guard") {
				limit = l
			}
			return "", 0, nil
		},
	}
	for _, step := range buildPart(t, "update_packages/upgrade", nil, nil) {
		if step.Name != "Verify package upgrade safety and record the installation attempt" {
			continue
		}
		resource, err := step.Build(&engine.Run{Mode: engine.Apply})
		if err != nil {
			t.Fatal(err)
		}
		if err := resource.Apply(sys, engine.Change{Needed: true}); err != nil {
			t.Fatal(err)
		}
	}
	if limit < 185*time.Minute {
		t.Fatalf("the guard's limit is %s", limit)
	}
}

func TestAptUpgradeWaitsForAnotherPackageManager(t *testing.T) {
	var got []string
	sys := &engine.System{Exec: func(name string, args ...string) (string, int, error) {
		got = append([]string{name}, args...)
		return "", 0, nil
	}}
	if err := (AptUpgrade{}).Apply(sys, engine.Change{Needed: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, "DPkg::Lock::Timeout=300") {
		t.Fatalf("%q", got)
	}
}
