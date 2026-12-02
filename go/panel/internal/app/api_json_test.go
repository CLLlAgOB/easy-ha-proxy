package app

import (
	"testing"

	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/pycompat"
)

func TestPanelDTOsPreserveMonitoringJSON(t *testing.T) {
	payload := api.MonitoringTraffic{
		OK:            true,
		MetricsWindow: api.MetricsWindow{Range: "1h", Since: int64(4), Until: nil},
		Backends:      []api.MonitoringTrafficRow{{Proxy: "example", Share: 100}},
	}
	value, err := dtoValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pycompat.PyJSON(value, pycompat.JSONOpts{Compact: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ok":true,"range":"1h","since":4,"until":null,"backends":[{"proxy":"example","bytes_in":0,"bytes_out":0,"sessions":0,"label":"","bytes_total":0,"share":100.0}],"bytes_total":0}`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
