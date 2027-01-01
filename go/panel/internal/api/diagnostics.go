package api

import "easy-ha-proxy/panel/shared/pyyaml"

type SimpleDNSCheck struct {
	OK               bool     `json:"ok"`
	Domain           string   `json:"domain"`
	Status           string   `json:"status"`
	Addresses        []string `json:"addresses"`
	GatewayAddresses []string `json:"gateway_addresses"`
	SuggestedAddress string   `json:"suggested_address"`
	DNSRequired      bool     `json:"dns_required"`
}

type SimpleBackendProbe struct {
	OK        bool   `json:"ok"`
	Host      string `json:"host"`
	Port      int64  `json:"port"`
	Reachable bool   `json:"reachable"`
	TLS       bool   `json:"tls"`
	Trusted   bool   `json:"trusted"`
	Checked   bool   `json:"checked"`
	Private   bool   `json:"private"`
	Error     string `json:"error"`
	// HTTPStatus is the server's answer to the health check's request, 0 when
	// it was not asked or did not answer; ExpectedStatus is what the check
	// wants, 0 when it only opens a connection.
	HTTPStatus     int64 `json:"http_status"`
	ExpectedStatus int64 `json:"expected_status"`
	// ConnectCheck: for a new site, check only that the server accepts
	// connections, because its healthy answer is not the expected one.
	ConnectCheck bool `json:"connect_check"`
}

// MetricsWindow preserves the values supplied by the metrics daemon, including
// explicit null values from older versions.
type MetricsWindow struct {
	Range any `json:"range"`
	Since any `json:"since"`
	Until any `json:"until"`
}

// Percentage preserves the JSON spelling of integral floats used by the panel.
type Percentage float64

func (p Percentage) MarshalJSON() ([]byte, error) {
	return []byte(pyyaml.FloatRepr(float64(p))), nil
}

type MonitoringChannels struct {
	OK bool `json:"ok"`
	MetricsWindow
	Channels   []MonitoringChannel `json:"channels"`
	Hidden     []MonitoringChannel `json:"hidden"`
	BytesTotal int64               `json:"bytes_total"`
}

type MonitoringChannel struct {
	Host         string     `json:"host"`
	Label        any        `json:"label"`
	Backends     []string   `json:"backends"`
	Backup       bool       `json:"backup"`
	BytesIn      int64      `json:"bytes_in"`
	BytesOut     int64      `json:"bytes_out"`
	Sessions     int64      `json:"sessions"`
	Hidden       bool       `json:"hidden"`
	DefaultLabel string     `json:"default_label"`
	BackendCount int        `json:"backend_count"`
	BytesTotal   int64      `json:"bytes_total"`
	Share        Percentage `json:"share"`
}

type MonitoringTraffic struct {
	OK bool `json:"ok"`
	MetricsWindow
	Backends   []MonitoringTrafficRow `json:"backends"`
	BytesTotal int64                  `json:"bytes_total"`
}

type MonitoringTrafficRow struct {
	Proxy      string     `json:"proxy"`
	BytesIn    int64      `json:"bytes_in"`
	BytesOut   int64      `json:"bytes_out"`
	Sessions   int64      `json:"sessions"`
	Label      string     `json:"label"`
	BytesTotal int64      `json:"bytes_total"`
	Share      Percentage `json:"share"`
}

type MonitoringRequests struct {
	OK bool `json:"ok"`
	MetricsWindow
	Backends      []MonitoringRequestRow `json:"backends"`
	RequestsTotal int64                  `json:"requests_total"`
}

type MonitoringRequestRow struct {
	Proxy         string     `json:"proxy"`
	Label         string     `json:"label"`
	Requests      int64      `json:"requests"`
	Answered      int64      `json:"answered"`
	Response4xx   int64      `json:"resp_4xx"`
	Response5xx   int64      `json:"resp_5xx"`
	Share4xx      Percentage `json:"share_4xx"`
	Share5xx      Percentage `json:"share_5xx"`
	ResponseMSAvg *int64     `json:"response_ms_avg"`
	ResponseMSMax *int64     `json:"response_ms_max"`
	BytesTotal    int64      `json:"bytes_total"`
}

type MonitoringEvents struct {
	OK              bool              `json:"ok"`
	Since           int64             `json:"since"`
	Until           int64             `json:"until"`
	Events          []MonitoringEvent `json:"events"`
	Truncated       bool              `json:"truncated"`
	AlertsAvailable bool              `json:"alerts_available"`
}

type MonitoringEvent struct {
	TS       int64   `json:"ts"`
	Kind     string  `json:"kind"`
	Label    string  `json:"label"`
	Object   string  `json:"object"`
	Actor    string  `json:"actor"`
	Summary  string  `json:"summary"`
	Severity *string `json:"severity,omitempty"`
	Rule     *string `json:"rule,omitempty"`
	Title    *string `json:"title,omitempty"`
}

type MonitoringAttention struct {
	OK        bool              `json:"ok"`
	Available bool              `json:"available"`
	Items     []MonitoringAlert `json:"items"`
	More      int               `json:"more"`
}

type MonitoringAlert struct {
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Subject  string `json:"subject"`
	Severity string `json:"severity"`
	Since    int64  `json:"since"`
	Summary  string `json:"summary"`
}
