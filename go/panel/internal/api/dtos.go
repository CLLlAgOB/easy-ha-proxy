// Package api declares JSON bodies owned by the web panel.
package api

import "encoding/json"

type SimpleSite struct {
	Name           string   `json:"name"`
	Domain         string   `json:"domain"`
	URL            string   `json:"url"`
	Server         string   `json:"server"`
	BackendSet     string   `json:"servers_preset,omitempty"`
	Host           string   `json:"host"`
	Port           int64    `json:"port"`
	ServerEditable bool     `json:"server_editable"`
	TLS            bool     `json:"tls"`
	Verify         bool     `json:"verify"`
	Access         string   `json:"access"`
	TwoFactor      bool     `json:"two_factor"`
	AccessEditable bool     `json:"access_editable"`
	AccessText     string   `json:"access_text"`
	ZeroTrust      bool     `json:"zero_trust"`
	Paused         bool     `json:"paused"`
	Passthrough    bool     `json:"passthrough"`
	Status         string   `json:"status"`
	StatusText     string   `json:"status_text"`
	Certificate    string   `json:"certificate"`
	HandConfigured bool     `json:"hand_configured"`
	HandReasons    []string `json:"hand_reasons"`
	Revision       string   `json:"revision"`
	// Checking: HAProxy has not decided yet whether the site's servers work.
	Checking bool             `json:"checking"`
	Check    *SimpleSiteCheck `json:"check,omitempty"`
}

// SimpleSiteCheck says why a server of the site fails HAProxy's health check.
type SimpleSiteCheck struct {
	Reason   string `json:"reason"` // status, connect, timeout, tls, answer
	Code     int64  `json:"code"`   // the HTTP status it answered with, for "status"
	Expected int64  `json:"expected"`
}

type Error struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error"`
	Unavailable bool   `json:"unavailable,omitempty"`
}

type SimpleSites struct {
	OK    bool         `json:"ok"`
	Sites []SimpleSite `json:"sites"`
}

type SimpleSiteResult struct {
	OK   bool       `json:"ok"`
	Site SimpleSite `json:"site"`
}

type SimpleChange struct {
	OK      bool    `json:"ok"`
	Name    string  `json:"name,omitempty"`
	Message string  `json:"message"`
	Detail  *string `json:"detail,omitempty"`
	// Revision of the saved site, for the page's next save.
	Revision string `json:"revision,omitempty"`
}

type LiveQuery struct {
	Window    int64  `json:"window"`
	IP        string `json:"ip,omitempty"`
	Host      string `json:"host,omitempty"`
	Query     string `json:"q,omitempty"`
	Status    string `json:"status,omitempty"`
	Blocked   bool   `json:"blocked,omitempty"`
	Banned    bool   `json:"banned,omitempty"`
	Country   string `json:"country,omitempty"`
	HideAdmin bool   `json:"hide_admin,omitempty"`
	Agent     string `json:"agent,omitempty"`
}

type MonitoringSites struct {
	OK    bool             `json:"ok"`
	Sites []MonitoringSite `json:"sites"`
}

type UpdateApply struct {
	Action       string   `json:"action"`
	PlanID       string   `json:"plan_id"`
	Components   []string `json:"components"`
	Confirmation string   `json:"confirmation"`
}

type BackupStart struct {
	Action     string `json:"action"`
	Passphrase string `json:"passphrase"`
	IncludeSSH bool   `json:"include_ssh"`
	Quiesce    bool   `json:"quiesce"`
}

type BackupRestore struct {
	Action          string `json:"action"`
	UploadID        string `json:"upload_id"`
	InspectionJobID string `json:"inspection_job_id"`
	Passphrase      string `json:"passphrase"`
	RestoreSSH      bool   `json:"restore_ssh"`
	Confirmation    string `json:"confirmation"`
	Scope           string `json:"scope"`
}

type BackupUpload struct {
	OK       bool   `json:"ok"`
	UploadID string `json:"upload_id"`
	Size     int64  `json:"size"`
}

type AlertTarget struct {
	Rule    string `json:"rule"`
	Subject string `json:"subject"`
	By      string `json:"by"`
}

type AlertMute struct {
	AlertTarget
	Mode    string          `json:"mode"`
	Seconds json.RawMessage `json:"seconds,omitempty"`
}
type MonitoringSite struct {
	Proxy string `json:"proxy"`
	Label string `json:"label"`
}

type ChartError struct {
	Error
	Available []string `json:"available"`
}

// SimpleSiteInput preserves the scalar values accepted by the form validators.
type SimpleSiteInput struct {
	Domain, Host, Port, BackendSet, TLS, Verify, Access, TwoFactor, ConnectCheck, Revision any
}
