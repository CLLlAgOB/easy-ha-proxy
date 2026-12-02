package app

import (
	"net/netip"

	"easy-ha-proxy/panel/internal/validation"
)

type ValueError = validation.ValueError

func valueErr(format string, args ...any) error { return validation.ValueErr(format, args...) }

func validateIdentifier(value any, label string) (string, error) {
	return validation.ValidateIdentifier(value, label)
}

func validateDomain(value any, label string, allowWildcard bool) (string, error) {
	return validation.ValidateDomain(value, label, allowWildcard)
}

func pyIPAddress(text string) (netip.Addr, bool) { return validation.PyIPAddress(text) }

func validateHost(value any, label string) (string, error) {
	return validation.ValidateHost(value, label)
}

func pyIPNetwork(text string) (netip.Prefix, bool) { return validation.PyIPNetwork(text) }

func validateCIDR(value any, label string) (string, error) {
	return validation.ValidateCIDR(value, label)
}

func validatePort(value any, label string) (int64, error) {
	return validation.ValidatePort(value, label)
}

func controlPlaneDomains(configText string) map[string][]string {
	return validation.ControlPlaneDomains(configText)
}

func ValidateControlPlaneTransition(active, candidate string) error {
	return validation.ValidateControlPlaneTransition(active, candidate)
}

func isBool(v any) bool { return validation.IsBool(v) }

func validateSite(siteV any, index int) error { return validation.ValidateSite(siteV, index) }

func routingNames(site *Map) map[string]bool { return validation.RoutingNames(site) }

func TCPIdentityConflict(candidate *Map, others []any) string {
	return validation.TCPIdentityConflict(candidate, others)
}

func ValidateProtectedVarsUnchanged(existing, candidate *Map, allow ...string) error {
	return validation.ValidateProtectedVarsUnchanged(existing, candidate, allow...)
}

func pyEqual(a, b any) bool { return validation.PyEqual(a, b) }

func ValidateConfigData(kind string, data *Map) error {
	return validation.ValidateConfigData(kind, data)
}

func normalizeAdminAllowedIPs(value any) ([]any, error) {
	return validation.NormalizeAdminAllowedIPs(value)
}

func SiteIdentityConflict(candidate *Map, others []any) string {
	return validation.SiteIdentityConflict(candidate, others, signInPortalConflict)
}

func isDigits(s string) bool { return validation.IsDigits(s) }

var dnsProfileRe = validation.DnsProfileRe

var caIDRe = validation.CaIDRe

var intervalRe = validation.IntervalRe

var controlRe = validation.ControlRe

func isBalanceAlgorithm(value string) bool { return validation.IsBalanceAlgorithm(value) }
