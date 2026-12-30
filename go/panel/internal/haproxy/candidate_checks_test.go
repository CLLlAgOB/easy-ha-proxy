package haproxy

import (
	"os"
	"strings"
	"testing"
)

func uploaded(t *testing.T, service *Service, kind, content string) string {
	t.Helper()
	ok, msg := service.UpdateYAMLFile(service.NewOp(), kind, content)
	if ok {
		return ""
	}
	return msg
}

func overwrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAnUploadedVarsFileCannotBringABrokenBackendSet(t *testing.T) {
	service := stateTestService(t)
	vars, _ := os.ReadFile(service.ConfigYAML)
	if msg := uploaded(t, service, "vars", string(vars)+"backend_presets:\n- {name: office, servers: [192.0.2.6]}\n"); !strings.Contains(msg, "backend set") {
		t.Fatalf("answer %q", msg)
	}
	if msg := uploaded(t, service, "vars", string(vars)+"backend_presets:\n- {name: office, servers: [{host: 192.0.2.6}]}\n"); msg != "" {
		t.Fatalf("a correct set was refused: %q", msg)
	}
}

// A setting that has no effect on a site must not block the other sites, and
// one that has must be refused with the name of its site.
func TestSitesAreCheckedWithTheDefaultsTheyRunWith(t *testing.T) {
	service := stateTestService(t)
	site := func(name, more string) string {
		return "- {name: " + name + ", domain: " + name + ".example.test, backend_ip: 192.0.2.1, backend_port: 80" + more + "}\n"
	}
	overwrite(t, service.ConfigYAML, "root_domain: example.test\nsite_defaults: {tcp_check: true}\n")
	if msg := uploaded(t, service, "websites", "sites:\n"+site("a", ", health_status: 52")+site("b", ", paused: true")); msg != "" {
		t.Fatalf("an unused status blocked the pause of another site: %s", msg)
	}
	overwrite(t, service.ConfigYAML, "root_domain: example.test\nsite_defaults: {}\n")
	msg := uploaded(t, service, "websites", "sites:\n"+site("b", "")+site("a", ", health_status: 52"))
	if !strings.Contains(msg, "health_status") || !strings.Contains(msg, "(site: 'a')") {
		t.Fatalf("answer %q", msg)
	}
}

func TestADateInTheLastAppliedFilesDoesNotStopTheNextApply(t *testing.T) {
	service := stateTestService(t)
	vars, _ := os.ReadFile(service.ConfigYAML)
	service.applyAllForTest(t)
	overwrite(t, service.StateVars, string(vars)+"note_date: 2026-01-02\n")
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.configSourcePayload(rendered, true, ""); err != nil {
		t.Fatalf("the date only stands in the old snapshot: %v", err)
	}

	overwrite(t, service.ConfigYAML, string(vars)+"note_date: 2026-01-02\n")
	if _, _, err := service.configSourcePayload(rendered, true, ""); err == nil || !strings.Contains(err.Error(), "vars.yml") {
		t.Fatalf("a date in the candidate: %v", err)
	}
}

func TestAppliedStateIsWrittenWholeOrNotAtAll(t *testing.T) {
	service := stateTestService(t)
	service.applyAllForTest(t)
	want, _ := os.ReadFile(service.StateVars)
	overwrite(t, service.ConfigYAML, string(want)+"note: {2026-01-02: x}\n") // has no JSON form
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SaveAppliedStateStrict(rendered); err == nil {
		t.Fatal("saved a state that cannot be written")
	}
	if got, _ := os.ReadFile(service.StateVars); string(got) != string(want) {
		t.Fatal("the snapshot is newer than the state that describes it")
	}
}
