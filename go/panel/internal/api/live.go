package api

type LiveDecisions struct {
	OK        bool           `json:"ok"`
	Kind      string         `json:"kind"`
	Decisions []LiveDecision `json:"decisions"`
	Next      int64          `json:"next"`
	Sources   []string       `json:"sources"`
}

type LiveDecision struct {
	ID         int64         `json:"id"`
	TS         int64         `json:"ts"`
	When       string        `json:"when"`
	IP         string        `json:"ip"`
	Country    string        `json:"country"`
	Label      string        `json:"label"`
	Outcome    string        `json:"outcome"`
	Code       int64         `json:"code"`
	Until      string        `json:"until"`
	Score      int64         `json:"score"`
	Strike     int64         `json:"strike"`
	Categories []string      `json:"categories"`
	Over       []LiveCounter `json:"over"`
}

type LiveCounter struct {
	Unknown bool   `json:"unknown"`
	Site    string `json:"site"`
	Counter string `json:"counter"`
	Value   int64  `json:"value"`
	Limit   any    `json:"limit"`
}

type LiveBan struct {
	OK                   bool   `json:"ok"`
	IP                   string `json:"ip,omitempty"`
	Code                 int64  `json:"code,omitempty"`
	DroppedFromAllowlist *bool  `json:"dropped_from_allowlist,omitempty"`
	Note                 string `json:"note,omitempty"`
	AllowListed          bool   `json:"allow_listed,omitempty"`
	Error                string `json:"error,omitempty"`
}
