package pycompat

import (
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func TestADateFromYAMLIsWrittenAsItsText(t *testing.T) {
	v, err := pyyaml.Load([]byte("since: 2026-01-02\n"))
	if err != nil {
		t.Fatal(err)
	}
	if text, err := PyJSON(v, JSONOpts{}); err != nil || text != `{"since": "2026-01-02"}` {
		t.Fatalf("%s, %v", text, err)
	}
}
