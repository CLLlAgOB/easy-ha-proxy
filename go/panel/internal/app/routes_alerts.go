package app

// Port of routes_alerts.py with alertd_client.py. The conditions and the
// notification policy live in easy-ha-proxy-alertd; here its state is only
// read and its settings written.

import (
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/router"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

const alertsMaxLimit = 500

func (deps *Deps) alertdTransport() *UnixHTTP {
	return &UnixHTTP{Service: "alertd", SocketPath: deps.alertSocket, TokenHeader: "X-Alertd-Token", Token: deps.alertToken}
}

func (deps *Deps) alertdGet(path string, params []router.QueryValue, timeout time.Duration) (any, error) {
	return deps.alertdTransport().Get(path, HTTPOptions{Params: params, Timeout: timeout})
}

// alertdPost is _post_json: a rejected setting comes back as 400 with a
// message worth showing, so the status is not raised on.
func (deps *Deps) alertdPost(path string, payload any, timeout time.Duration) (*pycompat.Map, error) {
	v, err := deps.alertdTransport().Post(path, payload, HTTPOptions{Timeout: timeout, WithToken: true, NoCheckStatus: true, RequireObject: true})
	if err != nil {
		return nil, err
	}
	m, _ := pycompat.AsMap(v)
	return m, nil
}

// alertsUnavailable is _unavailable: a degraded page, not an error page.
func (c *Ctx) alertsUnavailable(err error) error {
	var down *Unavailable
	if !errors.As(err, &down) {
		return err
	}
	log.Printf("alertd unavailable: %s", down.Msg)
	return c.apiJSON(503, api.Error{Unavailable: true, Error: down.Msg})
}

// pyIntArgOr is int(value) for a query value (None when absent).
func pyIntArgOr(raw string, present bool) (int64, bool) {
	if !present {
		return 0, false
	}
	n, err := pycompat.ParseInt(raw)
	return n, err == nil
}

func (c *Ctx) queryOpt(name string) (string, bool) {
	vals, has := c.R.URL.Query()[name]
	if !has || len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

func (c *Ctx) alertsLimit() int64 {
	n, ok := pyIntArgOr(c.queryOpt("limit"))
	if !ok {
		return 100
	}
	return max(1, min(alertsMaxLimit, n))
}

func (c *Ctx) alertsOffset() int64 {
	n, ok := pyIntArgOr(c.queryOpt("offset"))
	if !ok {
		return 0
	}
	return max(0, min(1_000_000, n))
}

// alertKey is _alert_key.
func alertKey(payload *pycompat.Map) (string, string) {
	rule := pycompat.TruncateRunes(pycompat.StripSpace(pycompat.StrOrEmpty(payload.Value("rule"))), 80)
	subject := pycompat.TruncateRunes(pycompat.StripSpace(pycompat.StrOrEmpty(payload.Value("subject"))), 200)
	return rule, subject
}

// alertsObject is "request.get_json(silent=True) or {}" followed by the
// isinstance(payload, dict) check.
func (c *Ctx) alertsObject() (*pycompat.Map, bool) {
	v := c.SilentJSON()
	if !truthy(v) {
		return pycompat.NewMap(), true
	}
	m, ok := pycompat.AsMap(v)
	return m, ok
}

func okStatus(ok bool, failed int) int {
	if ok {
		return 200
	}
	return failed
}

// joinStrings is ", ".join(list): a non-string item is the TypeError a 500 came from.
func joinStrings(v any, sep string) (string, error) {
	list, _ := pycompat.AsList(pycompat.OrValue(v, []any{}))
	parts := make([]string, 0, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return "", fmt.Errorf("sequence item %d: expected str instance, %s found", i, pycompat.TypeName(item))
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, sep), nil
}

func (a *App) registerAlerts() {
	a.Handle("routes.api_alerts_state", func(c *Ctx) error {
		data, err := a.Deps.alertdGet("/api/v1/alerts/state", []router.QueryValue{{Key: "limit", Value: fmt.Sprint(c.alertsLimit())}}, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		return c.JSON(200, data)
	})

	a.Handle("routes.api_alerts_health", func(c *Ctx) error {
		data, err := a.Deps.alertdGet("/api/v1/alerts/health", nil, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		return c.JSON(200, data)
	})

	a.Handle("routes.api_alerts_history", func(c *Ctx) error {
		// A page offset starts at 0; the limit's floor of 1 hid the newest entry.
		params := []router.QueryValue{{Key: "limit", Value: fmt.Sprint(c.alertsLimit())}, {Key: "offset", Value: fmt.Sprint(c.alertsOffset())}}
		for _, key := range []string{"rule", "severity"} {
			raw, _ := c.queryOpt(key)
			if v := pycompat.StripSpace(raw); v != "" {
				params = append(params, router.QueryValue{Key: key, Value: v})
			}
		}
		data, err := a.Deps.alertdGet("/api/v1/alerts/history", params, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		return c.JSON(200, data)
	})

	a.Handle("routes.api_alerts_portal", func(c *Ctx) error {
		// What the header of every page shows; short, it is asked for often.
		data, err := a.Deps.alertdGet("/api/v1/alerts/portal", nil, 5*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		return c.JSON(200, data)
	})

	a.Handle("routes.api_alerts_config", func(c *Ctx) error {
		payload, ok := c.alertsObject()
		if !ok {
			return c.apiJSON(400, api.Error{Error: "a JSON object is required"})
		}
		entry := AuditEntry{ObjectType: "alerts", ObjectID: "settings"}
		if !c.Superadmin() {
			entry.Result, entry.Detail = auditResultDenied, "superadmin required"
			c.RecordRequest("alerts.config", entry)
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		result, err := a.Deps.alertdPost("/api/v1/alerts/config", payload, 15*time.Second)
		if err != nil {
			var down *Unavailable
			if errors.As(err, &down) {
				entry.Result, entry.Detail = auditResultFailure, down.Msg
				c.RecordRequest("alerts.config", entry)
			}
			return c.alertsUnavailable(err)
		}
		saved := truthy(result.Value("ok"))
		// The webhook URL and the header value are secrets: the record names
		// the fields that were touched and never their values.
		var keys []string
		payload.Each(func(k, _ any) { keys = append(keys, pyStr(k)) })
		sort.Strings(keys)
		entry.Result = recordResult(saved)
		entry.Summary = "fields: " + strings.Join(keys, ", ")
		if !saved {
			entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 500)
		}
		c.RecordRequest("alerts.config", entry)
		return c.JSON(okStatus(saved, 400), result)
	})

	a.Handle("routes.api_alerts_quieten", func(c *Ctx) error {
		payload, ok := c.alertsObject()
		if !ok {
			return c.apiJSON(400, api.Error{Error: "a JSON object is required"})
		}
		rule, subject := alertKey(payload)
		mode := pycompat.StrOrEmpty(payload.Value("mode"))
		body := api.AlertMute{AlertTarget: api.AlertTarget{Rule: rule, Subject: subject, By: c.User()}, Mode: mode}
		summary := "mode: " + mode
		if seconds, has := payload.Get("seconds"); has {
			raw, err := json.Marshal(seconds)
			if err != nil {
				return err
			}
			body.Seconds = raw
			summary += ", seconds: " + pyStr(seconds)
		}
		request, err := apiObject(body)
		if err != nil {
			return err
		}
		result, err := a.Deps.alertdPost("/api/v1/alerts/quieten", request, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		done := truthy(result.Value("ok"))
		entry := AuditEntry{ObjectType: "alert", ObjectID: rule + ":" + subject, Result: recordResult(done), Summary: summary}
		if !done {
			entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 300)
		}
		c.RecordRequest("alerts.quieten", entry)
		return c.JSON(okStatus(done, 400), result)
	})

	a.Handle("routes.api_alerts_dismiss", func(c *Ctx) error {
		payload, ok := c.alertsObject()
		if !ok {
			return c.apiJSON(400, api.Error{Error: "a JSON object is required"})
		}
		rule, subject := alertKey(payload)
		request, err := apiObject(api.AlertTarget{Rule: rule, Subject: subject, By: c.User()})
		if err != nil {
			return err
		}
		result, err := a.Deps.alertdPost("/api/v1/alerts/dismiss", request, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		done := truthy(result.Value("ok"))
		entry := AuditEntry{ObjectType: "alert", ObjectID: rule + ":" + subject, Result: recordResult(done)}
		if !done {
			entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 300)
		}
		c.RecordRequest("alerts.dismiss", entry)
		return c.JSON(okStatus(done, 400), result)
	})

	a.Handle("routes.api_alerts_mail_retry", func(c *Ctx) error {
		result, err := a.Deps.alertdPost("/api/v1/alerts/mail/retry", pycompat.NewMap(), 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		done := truthy(result.Value("ok"))
		entry := AuditEntry{ObjectType: "alert", ObjectID: "mail.delivery_failed:relay", Result: recordResult(done)}
		if !done {
			entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 300)
		}
		c.RecordRequest("alerts.mail_retry", entry)
		return c.JSON(okStatus(done, 400), result)
	})

	a.Handle("routes.api_alerts_history_delete", func(c *Ctx) error {
		payload, isObject := c.alertsObject()
		entry := AuditEntry{ObjectType: "alerts", ObjectID: "history"}
		if !c.Superadmin() {
			entry.Result, entry.Detail = auditResultDenied, "superadmin required"
			c.RecordRequest("alerts.history_delete", entry)
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		if !isObject {
			return c.apiJSON(400, api.Error{Error: "a JSON object is required"})
		}
		body := pycompat.NewMap()
		summary := ""
		if payload.Value("all") == true {
			body.Set("all", true)
			summary = "all"
		} else {
			rows := 0
			if ids, ok := payload.Value("ids").([]any); ok {
				if len(ids) > 1000 {
					ids = ids[:1000]
				}
				body.Set("ids", ids)
				rows = len(ids)
			}
			summary = fmt.Sprintf("rows: %d", rows)
		}
		result, err := a.Deps.alertdPost("/api/v1/alerts/history/delete", body, 15*time.Second)
		if err != nil {
			return c.alertsUnavailable(err)
		}
		done := truthy(result.Value("ok"))
		if done {
			summary += ", deleted: " + pyStr(result.Value("deleted"))
		}
		entry.Result, entry.Summary = recordResult(done), summary
		if !done {
			entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 300)
		}
		c.RecordRequest("alerts.history_delete", entry)
		return c.JSON(okStatus(done, 400), result)
	})

	a.Handle("routes.api_alerts_test", func(c *Ctx) error {
		entry := AuditEntry{ObjectType: "alerts", ObjectID: "channels"}
		if !c.Superadmin() {
			entry.Result, entry.Detail = auditResultDenied, "superadmin required"
			c.RecordRequest("alerts.test", entry)
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		// The webhook can take as long as its own timeout: a longer budget.
		result, err := a.Deps.alertdPost("/api/v1/alerts/test", pycompat.NewMap(), 60*time.Second)
		if err != nil {
			var down *Unavailable
			if errors.As(err, &down) {
				entry.Result, entry.Detail = auditResultFailure, down.Msg
				c.RecordRequest("alerts.test", entry)
			}
			return c.alertsUnavailable(err)
		}
		done := truthy(result.Value("ok"))
		delivered, err := joinStrings(result.Value("delivered"), ", ")
		if err != nil {
			return err
		}
		if delivered == "" {
			delivered = "none"
		}
		entry.Result, entry.Summary = recordResult(done), "delivered: "+delivered
		if !done {
			errs, err := joinStrings(result.Value("errors"), "; ")
			if err != nil {
				return err
			}
			entry.Detail = pycompat.TruncateRunes(errs, 500)
		}
		c.RecordRequest("alerts.test", entry)
		return c.JSON(okStatus(done, 502), result)
	})
}
