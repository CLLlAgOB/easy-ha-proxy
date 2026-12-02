package app

import (
	"os"
	"time"

	"easy-ha-proxy/panel/internal/buildinfo"
	"easy-ha-proxy/panel/shared/pyyaml"
)

var buildInfoCache buildinfo.Cache

// UpdatedRequest is updated_client.updated_request.
func (a *App) UpdatedRequest(payload any, timeout time.Duration) (*pyyaml.Map, error) {
	return JSONLineRequest(a.Cfg.UpdatedSocket, payload, "software-update", timeout, 64*1024, 4*1024*1024)
}

func RememberBadge(summary any) any            { return buildInfoCache.RememberBadge(summary) }
func ForgetBadge()                             { buildInfoCache.ForgetBadge() }
func ForgetHAProxyVersion()                    { buildInfoCache.ForgetHAProxyVersion() }
func SyncHAProxyVersionFromStatus(result *Map) { buildInfoCache.SyncHAProxyVersionFromStatus(result) }

func (a *App) freshBadge() (any, any) { return buildInfoCache.FreshBadge(a.UpdatedRequest) }

func (a *App) updatesBadge(c *Ctx) any {
	if !c.Superadmin() {
		return nil
	}
	l, _ := a.freshBadge()
	return l
}

func (a *App) buildFooter(_ *Ctx) any {
	_, reported := a.freshBadge()
	version := buildInfoCache.HAProxyVersion(func() any {
		reply, err := HAProxyRuntimeCommand("show info", SOCKET, 2*time.Second)
		if err != nil {
			return nil
		}
		return buildinfo.ParseHAProxyVersion(reply)
	})
	return buildinfo.Footer(os.Getenv("EHP_BUILD_REVISION"), os.Getenv("EHP_BUILD_DATE"),
		os.Getenv("EHP_SOURCE_TREE"), serverTimeZone(), reported, version)
}

func serverTimeZone() string                   { return envOrFirst([]string{"EHP_SERVER_TIMEZONE", "TZ"}, "") }
func ServerLocation() (*time.Location, string) { return buildinfo.Location(serverTimeZone()) }
func FormatDatetime(value any) string          { return buildinfo.FormatDatetime(value, serverTimeZone()) }
