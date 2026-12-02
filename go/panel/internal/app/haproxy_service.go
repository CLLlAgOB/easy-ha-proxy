package app

import (
	"io"
	"os"
	"path/filepath"

	"easy-ha-proxy/panel/internal/haproxy"
)

// BaseDir is the Flask app's BASE_DIR and working directory.
var BaseDir = func() string {
	if v := os.Getenv("HAPROXY_ADMIN_BASE_DIR"); v != "" {
		return v
	}
	return "/opt/haproxy-admin"
}()

var (
	HAPTemplate      = filepath.Join(BaseDir, "config", "haproxy.cfg.j2")
	HAProxyCfgPath   = "/etc/haproxy/haproxy.cfg"
	WebsitesYAML     = filepath.Join(BaseDir, "config", "websites.yml")
	TCPYAML          = filepath.Join(BaseDir, "config", "tcp.yml")
	UDPYAML          = filepath.Join(BaseDir, "config", "udp.yml")
	ConfigYAML       = filepath.Join(BaseDir, "config", "vars.yml")
	HAProxyBackupDir = filepath.Join(BaseDir, "backups", "haproxy")
	StatePath        = filepath.Join(HAProxyBackupDir, "last_applied_state.json")
	StateWebsites    = filepath.Join(HAProxyBackupDir, "last_applied_websites.yml")
	StateTCP         = filepath.Join(HAProxyBackupDir, "last_applied_tcp.yml")
	StateVars        = filepath.Join(HAProxyBackupDir, "last_applied_vars.yml")
	PendingTxPath    = filepath.Join(HAProxyBackupDir, "pending_ui_transaction.json")
)

var (
	haproxyControlSocket = func() string {
		for _, k := range []string{"HAPROXY_CONTROL_SOCKET", "HAPROXY_RELOAD_SOCKET"} {
			if v := os.Getenv(k); v != "" {
				return v
			}
		}
		return "/run/easy-ha-proxy/haproxy-controld.sock"
	}()
	haproxyControlTimeout = envInt("HAPROXY_CONTROL_TIMEOUT", 10)
	haproxyGuardedTimeout = envInt("HAPROXY_GUARDED_APPLY_TIMEOUT", 420)
	haproxyConfirmTimeout = envInt("HAPROXY_CONFIG_CONFIRM_TIMEOUT", 120)
)

const ConfigGenerationHeader = haproxy.ConfigGenerationHeader

type ConfigApplyPreparationError = haproxy.ConfigApplyPreparationError
type Bundle = haproxy.Bundle
type namedPath = haproxy.NamedPath
type Spec = haproxy.Spec
type RenderError = haproxy.RenderError
type Op = haproxy.Op
type StaleEntry = haproxy.StaleEntry

var configSourceOrder = haproxy.ConfigSourceOrder
var hex64Re = haproxy.Hex64Re
var isoCountryRe = haproxy.IsoCountryRe

var configTemplates haproxy.TemplateCache

func haproxyService() *haproxy.Service {
	return &haproxy.Service{Paths: haproxy.Paths{BaseDir: BaseDir, HAPTemplate: HAPTemplate, HAProxyCfgPath: HAProxyCfgPath, WebsitesYAML: WebsitesYAML, TCPYAML: TCPYAML, UDPYAML: UDPYAML, ConfigYAML: ConfigYAML, HAProxyBackupDir: HAProxyBackupDir, StatePath: StatePath, StateWebsites: StateWebsites, StateTCP: StateTCP, StateVars: StateVars, PendingTxPath: PendingTxPath}, ControlSocket: haproxyControlSocket, ControlTimeout: haproxyControlTimeout, GuardedTimeout: haproxyGuardedTimeout, ConfirmTimeout: haproxyConfirmTimeout, TemplateCache: &configTemplates, MarkBackendSets: markBackendSets, FollowBackendSets: followBackendSets}
}

func fileExists(p string) bool { return haproxy.FileExists(p) }

func pyB64DecodeStrict(s string) ([]byte, error) { return haproxy.PyB64DecodeStrict(s) }

func readControldReply(reader io.Reader) ([]byte, error) { return haproxy.ReadControldReply(reader) }

func controldJSONRequest(command string, timeout int) *Map {
	return haproxyService().ControldJSONRequest(command, timeout)
}

func atomicWriteSnapshot(path string, raw []byte, mode os.FileMode) error {
	return haproxy.AtomicWriteSnapshot(path, raw, mode)
}

func CandidateRequestReachable(transactionID, requestGeneration string) bool {
	return haproxyService().CandidateRequestReachable(transactionID, requestGeneration)
}

func criticalControlPlaneChecks(cfgText string) ([]any, error) {
	return haproxy.CriticalControlPlaneChecks(cfgText)
}

func GetConfigTransactionStatus(op *Op, transactionID string) *Map {
	return haproxyService().GetConfigTransactionStatus(op, transactionID)
}

func ConfigTransactionIsPending(op *Op) (bool, string) {
	return haproxyService().ConfigTransactionIsPending(op)
}

func currentConfigSourcePaths() []namedPath { return haproxyService().CurrentConfigSourcePaths() }

func appliedConfigSourcePaths() []namedPath { return haproxyService().AppliedConfigSourcePaths() }

func readConfigSourceBundle(paths []namedPath, label string) (Bundle, error) {
	return haproxy.ReadConfigSourceBundle(paths, label)
}

func ConfigSourceGeneration(b Bundle) (string, error) { return haproxy.ConfigSourceGeneration(b) }

func sortedKeys(m map[string]bool) []string { return haproxy.SortedKeys(m) }

func sha256Hex(s string) string { return haproxy.Sha256Hex(s) }

func PreflightCfgConfirmation(cfgText string, allowDrift bool, expectedActive string) (*Map, error) {
	return haproxyService().PreflightCfgConfirmation(cfgText, allowDrift, expectedActive)
}

func BeginCfgConfirmation(op *Op, cfgText string, confirmTimeout int, allowDrift bool, expectedActive string) (*Map, error) {
	return haproxyService().BeginCfgConfirmation(op, cfgText, confirmTimeout, allowDrift, expectedActive)
}

func ConfirmCfgTransaction(op *Op, transactionID, candidateSHA string) *Map {
	return haproxyService().ConfirmCfgTransaction(op, transactionID, candidateSHA)
}

func RollbackCfgTransaction(op *Op, transactionID string) *Map {
	return haproxyService().RollbackCfgTransaction(op, transactionID)
}

func UDPListenPortConflict(start, end int64) string {
	return haproxyService().UDPListenPortConflict(start, end)
}

func ApplyUDPForwards() (bool, *Map, string) { return haproxyService().ApplyUDPForwards() }

func GetUDPRuntimeStatus() *Map { return haproxyService().GetUDPRuntimeStatus() }

func loadYAML(path string) (*Map, error) { return haproxy.LoadYAML(path) }

func RenderHAProxyCfg(extra map[string]any) (string, error) {
	return haproxyService().RenderHAProxyCfg(extra)
}

func SaveAppliedStateStrict(cfgText string) error {
	return haproxyService().SaveAppliedStateStrict(cfgText)
}

func EnsureAppliedStateBaseline(op *Op, cfgText string) (bool, error) {
	return haproxyService().EnsureAppliedStateBaseline(op, cfgText)
}

func CheckCfg(cfgText string) (int, string, string, error) { return haproxyService().CheckCfg(cfgText) }

func sourcePath(kind string) (string, bool) { return haproxyService().SourcePath(kind) }

func NewOp() *Op { return haproxyService().NewOp() }

func EntryRevision(entry any) string { return haproxy.EntryRevision(entry) }

func CheckEntryRevision(entry any, expected any, what string) error {
	return haproxy.CheckEntryRevision(entry, expected, what)
}

func UpdateYAMLFile(op *Op, kind, content string) (bool, string) {
	return haproxyService().UpdateYAMLFile(op, kind, content)
}

func UpdateYAMLFileForClient(op *Op, kind, content, clientIP string) (bool, string) {
	return haproxyService().UpdateYAMLFileForClient(op, kind, content, clientIP)
}

func replaceYAMLSource(kind, path, content string, allow ...string) (bool, string) {
	return haproxyService().ReplaceYAMLSource(kind, path, content, allow...)
}

func pyYAMLErrorText(err error) string { return haproxy.PyYAMLErrorText(err) }

func GetConfigDiffSummary(rendered *string) (*Map, error) {
	return haproxyService().GetConfigDiffSummary(rendered)
}

func GetHAProxyConfigurationState(op *Op) (*Map, error) {
	return haproxyService().GetHAProxyConfigurationState(op)
}

func RevertToLastAppliedState(op *Op) (bool, string) {
	return haproxyService().RevertToLastAppliedState(op)
}

func GetServerCfgText() string { return haproxyService().GetServerCfgText() }

func configForOperationalComparison(cfgText string) string {
	return haproxy.ConfigForOperationalComparison(cfgText)
}

func pyB64Decode(s string) ([]byte, error) { return haproxy.PyB64Decode(s) }
