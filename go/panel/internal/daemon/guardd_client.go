package daemon

// Port of guardd_client.py: the root easy-ha-proxy-guardd over its Unix
// socket. Reads the engine's state and changes its settings; the daemon
// validates every change again.

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/router"
	"fmt"
	"strings"
	"time"
)

func asObject(v any, err error) (*pycompat.Map, error) {
	if err != nil {
		return nil, err
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return nil, fmt.Errorf("'%s' object has no attribute 'get'", pycompat.TypeName(v))
	}
	return m, nil
}

func (clients Clients) GuarddGet(path string, params []router.QueryValue, timeout time.Duration) (*pycompat.Map, error) {
	return asObject(clients.guardd.Get(path, HTTPOptions{Params: params, Timeout: timeout}))
}

// guarddRequestLog is _request_log_get: a 404 with a body means the feature
// is off, not that the daemon is down.
func (clients Clients) GuarddRequestLog(path string, params []router.QueryValue) (*pycompat.Map, error) {
	return asObject(clients.guardd.Get(path, HTTPOptions{Params: params, Timeout: 15 * time.Second, NoCheckStatus: true, RequireObject: true}))
}

func (clients Clients) GuarddBanSchedule() (*pycompat.Map, error) {
	return clients.GuarddGet("/api/v1/guard/bans/schedule", nil, 2*time.Second)
}

func (clients Clients) GuarddIdentities() (*pycompat.Map, error) {
	return clients.GuarddGet("/api/v1/guard/identities", nil, 2*time.Second)
}

func (clients Clients) GuarddDecisions(address string) (*pycompat.Map, error) {
	return clients.GuarddGet("/api/v1/guard/decisions", []router.QueryValue{{Key: "ip", Value: address}, {Key: "limit", Value: "20"}}, 3*time.Second)
}

func (clients Clients) GuarddDecisionFeed(params []router.QueryValue) (*pycompat.Map, error) {
	return clients.GuarddGet("/api/v1/guard/decisions/feed", params, 5*time.Second)
}

func (clients Clients) GuarddLive(params []router.QueryValue) (*pycompat.Map, error) {
	return clients.GuarddRequestLog("/api/v1/guard/live", params)
}

func (clients Clients) GuarddAttackers() (*pycompat.Map, error) {
	return clients.GuarddRequestLog("/api/v1/guard/attackers", nil)
}

// guarddForgetBan tells the engine to drop its hold on an unbanned address.
func (clients Clients) GuarddForgetBan(ip string) (any, error) {
	return clients.guardd.Post("/api/v1/guard/ban/forget", pycompat.NewMap("ip", strings.TrimSpace(ip)),
		HTTPOptions{Timeout: 15 * time.Second, WithToken: true})
}

// guarddManualBan has the engine place an operator's ban and remember it.
func (clients Clients) GuarddManualBan(ip string) (*pycompat.Map, error) {
	return asObject(clients.guardd.Post("/api/v1/guard/ban/manual", pycompat.NewMap("ip", strings.TrimSpace(ip)),
		HTTPOptions{Timeout: 15 * time.Second, WithToken: true, NoCheckStatus: true, RequireObject: true}))
}

// guarddGetAny is _get_json for callers that hand the answer on as it is.
func (clients Clients) GuarddGetAny(path string, params []router.QueryValue, timeout time.Duration) (any, error) {
	return clients.guardd.Get(path, HTTPOptions{Params: params, Timeout: timeout})
}

// guarddChangeAny is _change for callers that hand the answer on as it is.
func (clients Clients) GuarddChangeAny(path string, body any, timeout time.Duration) (any, error) {
	return clients.guardd.Post(path, body, HTTPOptions{Timeout: timeout, WithToken: true, RejectedStatus: 400})
}

// guarddPostObject is a token-carrying POST whose body comes back whatever the status.
func (clients Clients) GuarddPostObject(path string, body any, timeout time.Duration) (*pycompat.Map, error) {
	return asObject(clients.guardd.Post(path, body, HTTPOptions{Timeout: timeout, WithToken: true, NoCheckStatus: true, RequireObject: true}))
}

// guarddSetMode switches between observing and enforcing.
func (clients Clients) GuarddSetMode(mode string) (any, error) {
	return clients.guardd.Post("/api/v1/guard/mode", pycompat.NewMap("mode", mode), HTTPOptions{Timeout: 30 * time.Second, WithToken: true})
}

func (clients Clients) GuarddAdaptiveBans(params []router.QueryValue, detail bool) (*pycompat.Map, error) {
	path := "/api/v1/guard/adaptive/bans"
	if detail {
		path = "/api/v1/guard/adaptive/ban"
	}
	return asObject(clients.guardd.Get(path, HTTPOptions{Params: params, Timeout: 5 * time.Second, NoCheckStatus: true, RequireObject: true}))
}
