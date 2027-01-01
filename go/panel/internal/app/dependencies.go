package app

import (
	"context"
	"easy-ha-proxy/panel/internal/forwards"
	websites "easy-ha-proxy/panel/internal/sites"
	"easy-ha-proxy/panel/shared/pycompat"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"easy-ha-proxy/panel/internal/audit"
	"easy-ha-proxy/panel/internal/buildinfo"
	"easy-ha-proxy/panel/internal/config"
	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/geoip"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/monitoring"
	"easy-ha-proxy/panel/internal/proxyruntime"
	"easy-ha-proxy/panel/internal/sitediagnostics"
)

// Deps owns configuration and process-local state for one panel.
type Deps struct {
	diagnosticLookup        func(context.Context, string) ([]string, error)
	diagnosticDial          func(context.Context, string, string) (net.Conn, error)
	portalDownloadSlots     chan struct{}
	autheliaBans            autheliaBansCache
	monitoring              monitoring.Service
	runtime                 *proxyruntime.Service
	displayNames            proxyruntime.DisplayNames
	portalHostsMu           sync.Mutex
	portalHosts             map[string]portalHostsEntry
	autheliaBansMaxResponse int64
	autheliaBansSocket      string
	autheliaBansTimeout     int64
	autheliaLogFile         string
	autheliaLogLimit        int64
	autheliaLogMaxScan      int64
	autheliaUsersMaxResp    int64
	autheliaUsersSocket     string
	autheliaUsersTimeout    int64
	varsSections            []*pycompat.Map
	editableFields          map[string]*pycompat.Map
	backupDirectory         string
	backupUploadLimit       int64
	haproxy.Paths
	SOCKET, WhitelistFile, WhitelistGlobalFile, AdminAllowlistFile, LogFile, BanTable, ControlSocket string
	haproxyControlSocket                                                                             string
	haproxyControlTimeout, haproxyGuardedTimeout, haproxyConfirmTimeout                              int
	configTemplates                                                                                  haproxy.TemplateCache
	mtlsDir, uiPrefsPath                                                                             string
	uiPrefsMu                                                                                        sync.Mutex
	uiPrefsMemo                                                                                      fileMemo[map[string]string]
	uiDefaultMemo                                                                                    fileMemo[string]
	countryReader                                                                                    *geoip.Reader
	buildInfoCache                                                                                   buildinfo.Cache
	auditLog                                                                                         *audit.AuditLog
	clients                                                                                          daemon.Clients
	portalRootDir, trashDirectory                                                                    string
	updateSocket, backupSocket, autheliaConfigdSocket                                                string
	metricsSocket, healthSocket, healthToken, alertSocket, alertToken                                string

	signInPortals             func() map[string]bool
	autheliaSetCookies        func([]*pycompat.Map) (bool, string)
	issueSignInPortalCert     func(signInDomain, *pycompat.Map, bool) *pycompat.Map
	signInDNSProfileKnown     func(string) bool
	signInDomainsMu           sync.Mutex
	loginRulesMu              sync.Mutex
	signInPending             func(*Op) (bool, string)
	autheliaConfigView        func() *pycompat.Map
	autheliaLoadRulesYAML     func() (string, error)
	autheliaSaveRulesFromYAML func(*Op, string, []any) (bool, string)
	autheliaConfigdRequest    func(*pycompat.Map) (*pycompat.Map, error)
	accessPortalDiscard       func(string) (string, error)
	accessPortalRestore       func(string, string) (bool, error)
	accessPortalForget        func(string, string) error
	trashRestorers            map[string]func(*Op, *pycompat.Map, *pycompat.Map) (bool, string, *pycompat.Map)
}

func configured(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func newDeps(cfg *config.Config) *Deps {
	base := configured(os.Getenv("HAPROXY_ADMIN_BASE_DIR"), "/opt/haproxy-admin")
	source := filepath.Join(base, "config")
	backup := filepath.Join(base, "backups", "haproxy")
	controld := configured(cfg.ControldSocket, "/run/easy-ha-proxy/haproxy-controld.sock")
	deps := &Deps{
		portalDownloadSlots:     make(chan struct{}, 4),
		portalHosts:             make(map[string]portalHostsEntry),
		autheliaBansMaxResponse: envBounded("AUTHELIA_BANS_MAX_RESPONSE_BYTES", 2*1024*1024, 4096, 16*1024*1024),
		autheliaBansSocket:      envStrip("AUTHELIA_BANS_SOCKET", ""),
		autheliaBansTimeout:     envBounded("AUTHELIA_BANS_SOCKET_TIMEOUT", 10, 2, 60),
		autheliaLogFile:         envStrip("AUTHELIA_LOG_FILE", ""),
		autheliaLogLimit:        envBounded("AUTHELIA_LOG_LIMIT", 200, 1, 1000),
		autheliaLogMaxScan:      envBounded("AUTHELIA_LOG_MAX_SCAN_BYTES", 16*1024*1024, 64*1024, 128*1024*1024),
		autheliaUsersMaxResp:    envBounded("AUTHELIA_USERS_MAX_RESPONSE_BYTES", 2*1024*1024, 4096, 16*1024*1024),
		autheliaUsersSocket:     envStrip("AUTHELIA_USERS_SOCKET", "/run/easy-ha-proxy/authelia-usersd.sock"),
		autheliaUsersTimeout:    envBounded("AUTHELIA_USERS_SOCKET_TIMEOUT", 10, 2, 60),
		backupDirectory:         envOr("EASY_HA_PROXY_BACKUP_EXCHANGE_ROOT", "/var/lib/easy-ha-proxy/backup-web"),
		backupUploadLimit:       envInt64("EASY_HA_PROXY_BACKUP_MAX_UPLOAD_BYTES", config.DefaultMaxUploadSize),
		Paths: haproxy.Paths{
			BaseDir: base, HAPTemplate: filepath.Join(source, "haproxy.cfg.j2"),
			HAProxyCfgPath: configured(cfg.HAProxyCfg, "/etc/haproxy/haproxy.cfg"),
			WebsitesYAML:   filepath.Join(source, "websites.yml"),
			TCPYAML:        filepath.Join(source, "tcp.yml"), UDPYAML: filepath.Join(source, "udp.yml"),
			ConfigYAML:    filepath.Join(source, "vars.yml"),
			StatePath:     filepath.Join(backup, "last_applied_state.json"),
			StateWebsites: filepath.Join(backup, "last_applied_websites.yml"),
			StateTCP:      filepath.Join(backup, "last_applied_tcp.yml"),
			StateVars:     filepath.Join(backup, "last_applied_vars.yml"),
			PendingTxPath: filepath.Join(backup, "pending_ui_transaction.json"),
		},
		SOCKET:                envStrip("SOCKET_PATH", configured(cfg.HAProxySocket, "/run/haproxy/admin.sock")),
		WhitelistFile:         envStrip("WHITELIST_GEO_FILE", configured(cfg.WhitelistGeo, "/etc/haproxy/geoip/whitelist.geo")),
		WhitelistGlobalFile:   envStrip("WHITELIST_GLOBAL_FILE", configured(cfg.WhitelistGlobal, "/etc/haproxy/whitelist.ip")),
		AdminAllowlistFile:    envStrip("ADMIN_ALLOWLIST_FILE", adminAllowlistFile),
		LogFile:               envStrip("LOG_FILE", configured(cfg.HAProxyLog, "/var/log/haproxy.log")),
		BanTable:              envOr("HAPADM_BAN_TABLE", configured(cfg.BanTable, "tbl_ban")),
		ControlSocket:         envStrip("HAPROXY_CONTROL_SOCKET", controld),
		haproxyControlSocket:  envOrFirst([]string{"HAPROXY_CONTROL_SOCKET", "HAPROXY_RELOAD_SOCKET"}, controld),
		haproxyControlTimeout: envInt("HAPROXY_CONTROL_TIMEOUT", 10),
		haproxyGuardedTimeout: envInt("HAPROXY_GUARDED_APPLY_TIMEOUT", 420),
		haproxyConfirmTimeout: envInt("HAPROXY_CONFIG_CONFIRM_TIMEOUT", 120),
		mtlsDir:               "/etc/haproxy/mtls",
		uiPrefsPath:           configured(os.Getenv("HAPROXY_ADMIN_UI_PREFS"), "/var/lib/haproxy-admin/ui-preferences.json"),
		countryReader:         geoip.NewReader(envOr("HAPROXY_ADMIN_GEOIP_DB", configured(cfg.GeoIPDBPath, "/etc/haproxy/geoip/current/dbip-country-lite.mmdb"))),
		auditLog:              audit.New(configured(cfg.AuditDatabase, configured(os.Getenv("AUDIT_DATABASE"), "/var/lib/easy-ha-proxy/audit/audit.db"))),
		clients: daemon.New(daemon.Config{
			CertdSocket:  envOr("CERTD_SOCKET_PATH", configured(cfg.CertdSocket, "/run/easy-ha-proxy/haproxy-certd.sock")),
			GuarddSocket: envOr("GUARDD_SOCKET_PATH", configured(cfg.GuarddSocket, "/run/easy-ha-proxy/easy-ha-proxy-guardd.sock")),
			GuarddToken:  envOr("GUARDD_TOKEN", cfg.GuarddToken),
		}),
		portalRootDir:         envOr("HAPROXY_ADMIN_PORTAL_DIR", "/var/lib/haproxy-admin/access-portals"),
		trashDirectory:        configured(os.Getenv("HAPROXY_ADMIN_TRASH_DIR"), "/var/lib/haproxy-admin/trash"),
		updateSocket:          envOrFirst([]string{"EASY_HA_PROXY_UPDATED_SOCKET", "UPDATED_SOCKET_PATH"}, configured(cfg.UpdatedSocket, "/run/easy-ha-proxy/easy-ha-proxy-updated.sock")),
		backupSocket:          envOrFirst([]string{"EASY_HA_PROXY_BACKUPD_SOCKET", "BACKUPD_SOCKET_PATH"}, configured(cfg.BackupdSocket, "/run/easy-ha-proxy/easy-ha-proxy-backupd.sock")),
		autheliaConfigdSocket: envOr("AUTHELIA_CONFIG_SOCKET", configured(cfg.AutheliaCfgSocket, "/run/easy-ha-proxy/authelia-configd.sock")),
		metricsSocket:         envStrip("METRICSD_SOCKET_PATH", configured(cfg.MetricsdSocket, "/run/easy-ha-proxy/easy-ha-proxy-metricsd.sock")),
		healthSocket:          envStrip("HEALTHD_SOCKET_PATH", configured(cfg.HealthdSocket, "/run/easy-ha-proxy/haproxy-healthd.sock")),
		healthToken:           strings.TrimSpace(envOr("HEALTHD_TOKEN", cfg.HealthdToken)),
		alertSocket:           envStrip("ALERTD_SOCKET_PATH", configured(cfg.AlertdSocket, "/run/easy-ha-proxy/easy-ha-proxy-alertd.sock")),
		alertToken:            strings.TrimSpace(envOr("ALERTD_TOKEN", cfg.AlertdToken)),
	}
	deps.displayNames.Path = strings.TrimSpace(envOr("HAPROXY_CFG", "/etc/haproxy/haproxy.cfg"))
	deps.monitoring = monitoring.Service{Socket: deps.metricsSocket, Display: &deps.displayNames, Audit: deps.Audit(), AlertGet: deps.alertdGet}
	deps.runtime = proxyruntime.New(proxyruntime.Config{
		Socket: deps.SOCKET, WhitelistFile: deps.WhitelistFile, WhitelistGlobalFile: deps.WhitelistGlobalFile,
		ControlSocket: deps.ControlSocket,
		ExcludeExact:  envOr("UI_EXCLUDE_EXACT", "be_admin,be_stats,be_http_challenge,be_tls_terminator,be_maintenance"),
		ExcludePrefix: envOr("UI_EXCLUDE_PREFIX", "tbl_"),
		CountryReader: deps.countryReader, Clients: deps.clients,
		DisplayNames: deps.displayNames.Load, ReloadHAProxy: deps.ReloadHAProxy, ControldGetAttackers: deps.ControldGetAttackers,
	})
	deps.signInPortals = deps.defaultSignInPortals
	deps.autheliaSetCookies = deps.defaultAutheliaSetCookies
	deps.issueSignInPortalCert = deps.defaultIssueSignInPortalCert
	deps.signInDNSProfileKnown = deps.dnsProfileKnown
	deps.signInPending = deps.ConfigTransactionIsPending
	deps.autheliaConfigView = deps.defaultAutheliaConfigView
	deps.trashRestorers = map[string]func(*Op, *pycompat.Map, *pycompat.Map) (bool, string, *pycompat.Map){
		"site": deps.restoreSite, "tcp": deps.restoreTCP, "udp": deps.restoreUDP,
	}
	deps.initAccessPortal()
	deps.initAutheliaACL()
	deps.initVarsEditor()
	return deps
}

func (deps *Deps) EnsureWhitelistFile() { deps.runtime.EnsureWhitelistFile() }

func (deps *Deps) sitesService() *websites.Service {
	return websites.New(websites.Config{
		Proxy: deps.haproxyService(), Clients: deps.clients, Trash: deps.trashStore(), MTLSDirectory: deps.mtlsDir,
		PortalConflict: deps.signInPortalConflict, DiscardPortal: deps.accessPortalDiscard,
		RestorePortal: deps.accessPortalRestore, RestoreTrashedPortal: deps.TrashRestoreAccessPage,
		SignInCertificates: deps.signInPortalCertsBeforeApply,
		AutheliaLoadRules:  deps.autheliaLoadRulesYAML, AutheliaSaveRules: deps.autheliaSaveRulesFromYAML,
		AutheliaRequest: deps.autheliaConfigdRequest,
		AutheliaCarryRules: func(op *Op, before, after *pycompat.Map) (bool, string) {
			note := deps.SyncSiteLoginAfterSave(op, before, after, nil)
			if note == loginRuleAdded {
				return true, websites.GateRuleAdded
			}
			return note == "" || note == loginRuleNoRestart || note == loginRuleClosed || loginNoteOK(note), note
		},
	})
}

func (deps *Deps) restoreSite(op *Op, entry, extra *pycompat.Map) (bool, string, *pycompat.Map) {
	ok, message, info := deps.sitesService().RestoreSite(op, entry, extra)
	if ok && entry.Value("access_gate") != true { // a service site has got its rule already
		if note := deps.syncNewSite(op, pycompat.StrOrEmpty(entry.Value("name"))); note != "" && !loginNoteOK(note) {
			info.Set("warning", strings.TrimSpace(pycompat.OrStr(info.Value("warning"))+" "+note))
		}
	}
	return ok, message, info
}

func (deps *Deps) forwardsService() *forwards.Service {
	return &forwards.Service{Proxy: deps.haproxyService(), Trash: deps.trashStore()}
}

func (deps *Deps) restoreTCP(op *Op, entry, extra *pycompat.Map) (bool, string, *pycompat.Map) {
	return deps.forwardsService().RestoreTCPProxy(op, entry, extra)
}

func (deps *Deps) restoreUDP(op *Op, entry, extra *pycompat.Map) (bool, string, *pycompat.Map) {
	return deps.forwardsService().RestoreUDPForward(op, entry, extra)
}

func (deps *Deps) siteDiagnostics() sitediagnostics.Service {
	return sitediagnostics.Service{ConfigYAML: deps.ConfigYAML, LookupHost: deps.diagnosticLookup, Dial: deps.diagnosticDial}
}
