package app

import (
	"errors"
	"log"

	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/monitoring"
	"easy-ha-proxy/panel/internal/pycompat"
)

func (c *Ctx) monitoringWindow() *monitoring.Window {
	since, hasSince := c.queryOpt("since")
	until, hasUntil := c.queryOpt("until")
	return monitoring.NormalizeWindow(since, until, hasSince, hasUntil)
}

func (c *Ctx) monitoringRange() string {
	raw, _ := c.queryOpt("range")
	return monitoring.Range(raw)
}

func (c *Ctx) metricsdFailure(err error) error {
	if !isUnavailable(err) {
		return err
	}
	log.Printf("metricsd unavailable: %v", err)
	return c.apiJSON(503, api.Error{Unavailable: true, Error: err.Error()})
}

func monitoringChart[T any](load func(*monitoring.Service, string, *monitoring.Window) (T, error)) HandlerFunc {
	return func(c *Ctx) error {
		out, err := load(&c.App.Deps.monitoring, c.monitoringRange(), c.monitoringWindow())
		if err != nil {
			return c.metricsdFailure(err)
		}
		return c.apiJSON(200, out)
	}
}

func (a *App) registerMonitoring() {
	a.Handle("routes.api_monitoring_sites", func(c *Ctx) error {
		sites, err := a.Deps.monitoring.Sites()
		if err != nil {
			return c.metricsdFailure(err)
		}
		return c.apiJSON(200, api.MonitoringSites{OK: true, Sites: sites})
	})

	a.Handle("routes.api_monitoring_channels", monitoringChart((*monitoring.Service).Channels))
	a.Handle("routes.api_monitoring_backends", monitoringChart((*monitoring.Service).BackendTraffic))
	a.Handle("routes.api_monitoring_backend_requests", monitoringChart((*monitoring.Service).BackendRequests))
	a.Handle("routes.api_monitoring_events", func(c *Ctx) error {
		out, err := a.Deps.monitoring.Events(c.monitoringRange(), c.monitoringWindow())
		if err != nil {
			return err
		}
		return c.apiJSON(200, out)
	})
	a.Handle("routes.api_monitoring_attention", func(c *Ctx) error {
		out, err := a.Deps.monitoring.Attention()
		if err != nil {
			return err
		}
		return c.apiJSON(200, out)
	})

	a.Handle("routes.api_monitoring_channel_labels", func(c *Ctx) error {
		raw := c.silentJSONMap()
		entry := AuditEntry{ObjectType: "monitoring"}
		if !c.Superadmin() {
			entry.Result, entry.Detail = auditResultDenied, "superadmin required"
			c.RecordRequest("monitoring.channel_labels", entry)
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		payload, ok := pycompat.AsMap(raw)
		if !ok {
			return pycompat.MissingAttribute(raw, "get")
		}
		result, err := a.Deps.monitoring.SaveChannelLabels(payload.Value("labels"), payload.Value("hidden"))
		if err != nil {
			if msg, refused := refusal(err); refused {
				entry.Result, entry.Detail = auditResultFailure, msg
				c.RecordRequest("monitoring.channel_labels", entry)
				return c.apiJSON(400, api.Error{Error: msg})
			}
			return c.metricsdFailure(err)
		}
		entry.After, entry.Detail = result.Value("labels"), "uplink names changed"
		c.RecordRequest("monitoring.channel_labels", entry)
		return c.JSON(200, result)
	})

	a.Handle("routes.api_monitoring_monitors", func(c *Ctx) error {
		raw := c.silentJSONMap()
		entry := AuditEntry{ObjectType: "monitoring"}
		if !c.Superadmin() {
			entry.Result, entry.Detail = auditResultDenied, "superadmin required"
			c.RecordRequest("monitoring.monitors", entry)
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		payload, ok := pycompat.AsMap(raw)
		if !ok {
			return pycompat.MissingAttribute(raw, "get")
		}
		changesV := payload.Value("monitors")
		result, err := a.Deps.monitoring.SaveMonitors(changesV)
		if err != nil {
			if msg, refused := refusal(err); refused {
				entry.Result, entry.Detail = auditResultFailure, msg
				c.RecordRequest("monitoring.monitors", entry)
				return c.apiJSON(400, api.Error{Error: msg})
			}
			return c.metricsdFailure(err)
		}
		entry.After, entry.Detail = changesV, "monitors switched"
		c.RecordRequest("monitoring.monitors", entry)
		return c.JSON(200, result)
	})

	sited := func(path string, chart bool) HandlerFunc {
		return func(c *Ctx) error {
			query := monitoring.SiteQuery{Range: c.monitoringRange(), Window: c.monitoringWindow()}
			query.Site, _ = c.queryOpt("site")
			if chart {
				raw, _ := c.queryOpt("chart")
				query.Chart = monitoring.Chart(raw)
				if query.Chart == "" {
					return c.apiJSON(400, api.ChartError{Error: api.Error{Error: "unknown chart"}, Available: monitoring.Charts()})
				}
				query.Components, _ = c.queryOpt("components")
			}
			payload, err := a.Deps.monitoring.ForSite(path, query)
			if err != nil {
				return c.metricsdFailure(err)
			}
			return c.JSON(200, payload)
		}
	}
	a.Handle("routes.api_monitoring_summary", sited("/api/v1/metrics/summary", false))
	a.Handle("routes.api_monitoring_series", sited("/api/v1/metrics/series", true))
	a.Handle("routes.api_monitoring_states", sited("/api/v1/metrics/states", false))

	a.Handle("routes.api_monitoring_storage", func(c *Ctx) error {
		v, err := a.Deps.monitoring.Storage()
		if err != nil {
			return c.metricsdFailure(err)
		}
		return c.JSON(200, v)
	})
}

// refusal reports a ValueError the view turns into a 400: a local check or
// the daemon's own refusal.
func refusal(err error) (string, bool) {
	var verr *ValueError
	var rej *Rejected
	switch {
	case errors.As(err, &verr):
		return verr.Msg, true
	case errors.As(err, &rej):
		return rej.Msg, true
	}
	return "", false
}
