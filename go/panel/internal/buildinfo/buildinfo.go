package buildinfo

// Ports of build_info.py, updates_badge.py, updated_client.py and
// server_time.format_datetime.

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pyyaml"
)

var (
	revisionRe       = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	treeRe           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionRe        = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.]{1,24})?$`)
	haproxyVersionRe = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:[-+~][0-9A-Za-z.+~-]{0,60})?$`)
)

const (
	haproxyVersionTTL = 300 * time.Second
	badgeTTL          = 60 * time.Second
	badgeTimeout      = time.Second
)

type badgeCache struct {
	mu    sync.Mutex
	at    time.Time
	level any
	build any
}

type haproxyVersionCache struct {
	mu    sync.Mutex
	at    time.Time
	value any
}

// Cache limits polling the update broker and the HAProxy runtime socket.
type Cache struct {
	badge      badgeCache
	haproxyVer haproxyVersionCache
}

// RememberBadge is updates_badge.remember.
func (cache *Cache) RememberBadge(summary any) any {
	var level, build any
	if m, ok := summary.(*pyyaml.Map); ok {
		if l, ok := m.Value("level").(string); ok && (l == "product" || l == "os") {
			level = l
		}
		if b, ok := m.Value("build").(*pyyaml.Map); ok {
			build = b
		}
	}
	cache.badge.mu.Lock()
	cache.badge.at = time.Now()
	cache.badge.level = level
	cache.badge.build = build
	cache.badge.mu.Unlock()
	return level
}

// ForgetBadge is updates_badge.forget.
func (cache *Cache) ForgetBadge() {
	cache.badge.mu.Lock()
	cache.badge.at = time.Time{}
	cache.badge.level = nil
	cache.badge.build = nil
	cache.badge.mu.Unlock()
}

func (cache *Cache) FreshBadge(request func(any, time.Duration) (*pyyaml.Map, error)) (any, any) {
	cache.badge.mu.Lock()
	if !cache.badge.at.IsZero() && time.Since(cache.badge.at) < badgeTTL {
		l, b := cache.badge.level, cache.badge.build
		cache.badge.mu.Unlock()
		return l, b
	}
	cache.badge.mu.Unlock()
	result, err := request(map[string]any{"action": "summary"}, badgeTimeout)
	if err == nil && jinja.Truthy(result.Value("ok")) {
		cache.RememberBadge(result)
	} else {
		cache.RememberBadge(nil)
	}
	cache.badge.mu.Lock()
	defer cache.badge.mu.Unlock()
	return cache.badge.level, cache.badge.build
}

func ParseHAProxyVersion(reply string) any {
	for _, line := range pycompat.SplitLines(reply) {
		name, value, _ := strings.Cut(line, ":")
		if strings.TrimSpace(name) == "Version" {
			full := strings.TrimSpace(value)
			if !haproxyVersionRe.MatchString(full) {
				return nil
			}
			short := full
			if i := strings.IndexAny(full, "-+~"); i >= 0 {
				short = full[:i]
			}
			m := pyyaml.NewMap()
			m.Set("short", short)
			m.Set("full", full)
			return m
		}
	}
	return nil
}

// ForgetHAProxyVersion drops the cached footer HAProxy version so the next
// render queries the live HAProxy runtime socket immediately.
func (cache *Cache) ForgetHAProxyVersion() {
	cache.haproxyVer.mu.Lock()
	cache.haproxyVer.at = time.Time{}
	cache.haproxyVer.value = nil
	cache.haproxyVer.mu.Unlock()
}

func (cache *Cache) CachedHAProxyVersionFull() string {
	cache.haproxyVer.mu.Lock()
	defer cache.haproxyVer.mu.Unlock()
	if cache.haproxyVer.at.IsZero() {
		return ""
	}
	if m, ok := cache.haproxyVer.value.(*pyyaml.Map); ok {
		return strings.TrimSpace(pycompat.StrOrEmpty(m.Value("full")))
	}
	return ""
}

func jobTouchesHAProxy(job *pyyaml.Map) bool {
	if job == nil {
		return false
	}
	op := strings.ToLower(strings.TrimSpace(pycompat.StrOrEmpty(job.Value("operation"))))
	if op == "haproxy-transition" || op == "haproxy-migrate" {
		return true
	}
	if list, ok := job.Value("components").([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok && (s == "haproxy" || s == "all") {
				return true
			}
		}
	}
	return false
}

// SyncHAProxyVersionFromStatus invalidates the cached HAProxy footer version
// whenever a status poll reports an active HAProxy change or a running/applied
// HAProxy version that differs from the cached value.
func (cache *Cache) SyncHAProxyVersionFromStatus(result *pyyaml.Map) {
	if result == nil {
		return
	}
	if active, ok := result.Value("active_job").(*pyyaml.Map); ok && jobTouchesHAProxy(active) {
		cache.ForgetHAProxyVersion()
		return
	}
	cached := cache.CachedHAProxyVersionFull()
	if cached == "" {
		return
	}
	if op, ok := result.Value("haproxy_operation").(*pyyaml.Map); ok {
		phase := strings.ToLower(strings.TrimSpace(pycompat.StrOrEmpty(op.Value("phase"))))
		if phase == "committed" {
			if target := strings.TrimSpace(pycompat.StrOrEmpty(op.Value("target_runtime_version"))); target != "" && target != cached {
				cache.ForgetHAProxyVersion()
				return
			}
		} else if phase == "rolled_back" {
			if old := strings.TrimSpace(pycompat.StrOrEmpty(op.Value("old_version"))); old != "" && old != cached {
				cache.ForgetHAProxyVersion()
				return
			}
		}
	}
	if plan, ok := result.Value("plan").(*pyyaml.Map); ok {
		if comps, ok := plan.Value("components").([]any); ok {
			for _, item := range comps {
				comp, ok := item.(*pyyaml.Map)
				if !ok || pycompat.StrOrEmpty(comp.Value("id")) != "haproxy" {
					continue
				}
				if details, ok := comp.Value("details").(*pyyaml.Map); ok {
					if running := strings.TrimSpace(pycompat.StrOrEmpty(details.Value("running_version"))); running != "" && running != cached {
						cache.ForgetHAProxyVersion()
						return
					}
				}
			}
		}
	}
}

func (cache *Cache) HAProxyVersion(read func() any) any {
	cache.haproxyVer.mu.Lock()
	if !cache.haproxyVer.at.IsZero() && time.Since(cache.haproxyVer.at) < haproxyVersionTTL {
		v := cache.haproxyVer.value
		cache.haproxyVer.mu.Unlock()
		return v
	}
	cache.haproxyVer.mu.Unlock()
	v := read()
	cache.haproxyVer.mu.Lock()
	cache.haproxyVer.value = v
	cache.haproxyVer.at = time.Now()
	cache.haproxyVer.mu.Unlock()
	return v
}

func buildEntry(revision, committedAt, webTree any, zone string) any {
	rev := strings.ToLower(strings.TrimSpace(pycompat.StrOrEmpty(revision)))
	if !revisionRe.MatchString(rev) {
		return nil
	}
	tree := strings.ToLower(strings.TrimSpace(pycompat.StrOrEmpty(webTree)))
	if !treeRe.MatchString(tree) {
		tree = ""
	}
	m := pyyaml.NewMap()
	m.Set("revision", rev[:7])
	m.Set("when", FormatDatetime(committedAt, zone))
	m.Set("web_tree", tree)
	return m
}

func Footer(revision, date, tree, zone string, reported, haproxyVersion any) any {
	panel := buildEntry(revision, date, tree, zone)
	var host any
	rep, isMap := reported.(*pyyaml.Map)
	if isMap {
		// This panel's image is fingerprinted like the host's go_web_tree.
		host = buildEntry(rep.Value("revision"), rep.Value("committed_at"), rep.Value("go_web_tree"), zone)
	}
	var match any
	if pm, ok := panel.(*pyyaml.Map); ok {
		if hm, ok := host.(*pyyaml.Map); ok {
			pt, _ := pm.Value("web_tree").(string)
			ht, _ := hm.Value("web_tree").(string)
			if pt != "" && ht != "" {
				match = pt == ht
			}
		}
	}
	version := ""
	if isMap {
		v := strings.TrimSpace(pycompat.StrOrEmpty(rep.Value("version")))
		if versionRe.MatchString(v) {
			version = v
		}
	}
	out := pyyaml.NewMap()
	out.Set("panel", panel)
	out.Set("host", host)
	out.Set("match", match)
	out.Set("version", version)
	out.Set("haproxy", haproxyVersion)
	return out
}

// ServerLocation is server_time.timezone().
func Location(name string) (*time.Location, string) {
	if name == "" {
		return time.UTC, "UTC"
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC, "UTC"
	}
	return loc, name
}

// FormatDatetime is server_time.format_datetime.
func FormatDatetime(value any, zone string) string {
	raw := strings.ReplaceAll(pycompat.StrOrEmpty(value), "Z", "+00:00")
	t, ok := parseISOAny(raw)
	if !ok {
		return ""
	}
	loc, _ := Location(zone)
	return t.In(loc).Format("2006-01-02 15:04 MST")
}

// parseISOAny is datetime.fromisoformat; a naive value is taken as UTC.
func parseISOAny(raw string) (time.Time, bool) {
	layouts := []string{
		"2006-01-02T15:04:05.999999999-07:00", "2006-01-02T15:04:05-07:00", "2006-01-02T15:04-07:00",
		"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05-07:00", "2006-01-02 15:04-07:00",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, raw); err == nil {
			return t, true
		}
	}
	naive := []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"}
	for _, l := range naive {
		if t, err := time.ParseInLocation(l, raw, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
