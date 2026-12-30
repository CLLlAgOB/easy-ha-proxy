package sites

// Port of services_haproxy_sites.py: websites.yml editing.

import (
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/trash"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pyyaml"
)

type Config struct {
	Proxy                *haproxy.Service
	Clients              daemon.Clients
	Trash                trash.Store
	MTLSDirectory        string
	PortalConflict       func(*pycompat.Map) string
	DiscardPortal        func(string) (string, error)
	RestorePortal        func(string, string) (bool, error)
	RestoreTrashedPortal func(string, string) string
	SignInCertificates   func() []any
	AutheliaLoadRules    func() (string, error)
	AutheliaSaveRules    func(*haproxy.Op, string, []any) (bool, string)
	AutheliaRequest      func(*pycompat.Map) (*pycompat.Map, error)
	// AutheliaCarryRules gives a new access page its rule (before is nil) or takes
	// the rules over to its new address.
	AutheliaCarryRules func(op *haproxy.Op, before, after *pycompat.Map) (ok bool, note string)
}

type Service struct {
	config Config
}

func New(config Config) *Service { return &Service{config: config} }

var (
	allowSplitRe    = regexp.MustCompile(`[,;\s]+`)
	nameListSplitRe = regexp.MustCompile(`[,\s]+`)
)

func PauseKeys() [3]string { return [3]string{"paused", "cert_renewal_paused", "certificate_disabled"} }

const gateRuleWarning = "The site is back, but its Authelia login rule could not be added; add a one_factor rule for it on the Authelia access rules page."

func normalizeAllowIPs(value any) ([]any, error) {
	if value == nil || value == "" {
		return []any{}, nil
	}
	if l, ok := value.([]any); ok && len(l) == 0 {
		return []any{}, nil
	}
	if s, ok := value.(string); ok {
		var parts []any
		for _, p := range allowSplitRe.Split(s, -1) {
			if p != "" {
				parts = append(parts, p)
			}
		}
		value = parts
	}
	list, ok := pycompat.AsList(value)
	if !ok {
		if value == nil {
			return []any{}, nil
		}
		return nil, &validation.ValueError{Msg: "The access list must be a list of addresses or networks"}
	}
	if len(list) > 64 {
		return nil, &validation.ValueError{Msg: "The access list may hold at most 64 addresses"}
	}
	seen := []any{}
	for i, e := range list {
		c, err := validation.ValidateCIDR(e, fmt.Sprintf("allow_ips[%d]", i))
		if err != nil {
			return nil, err
		}
		dup := false
		for _, s := range seen {
			if s == c {
				dup = true
			}
		}
		if !dup {
			seen = append(seen, c)
		}
	}
	return seen, nil
}

// ClientAuthCAIDs is client_auth_ca_ids (nil when unknown).
func (service *Service) ClientAuthCAIDs() map[string]bool {
	info, err := os.Stat(service.config.MTLSDirectory)
	if err != nil || !info.IsDir() {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(service.config.MTLSDirectory, "issuers-*.list"))
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, m := range matches {
		out[strings.TrimPrefix(trash.Stem(m), "issuers-")] = true
	}
	return out
}

func emptyCertStatus(state, short, tooltip string) *pycompat.Map {
	return pycompat.NewMap("state", state, "short", short, "tooltip", tooltip, "haproxy_path", nil, "haproxy_has", false,
		"haproxy_not_after", nil, "haproxy_days_left", nil, "le_path", nil, "le_has", false, "le_not_after", nil, "le_days_left", nil)
}

// CertStatusForSite is get_cert_status_for_site.
func (service *Service) CertStatusForSite(eff *pycompat.Map) *pycompat.Map {
	domain := pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name")))
	if domain == "" {
		return emptyCertStatus("no_domain", "no domain", "Cannot check certificate: the site has no domain.")
	}
	var names []string
	if !jinja.Truthy(eff.Value("tcp_passthrough")) {
		names = siteCertificateNames(eff, domain)
	}
	asked := []string{domain}
	for _, n := range names {
		asked = append(asked, askedCertificateName(n))
	}
	items := service.config.Clients.CertdStatusForDomains(asked)
	status, ok := pycompat.AsMap(items.Value(domain))
	if !ok {
		// certd refuses the whole question for one name it does not accept.
		status, names = service.config.Clients.CertdStatusForDomain(domain), nil
	}
	if status.Len() == 0 {
		return emptyCertStatus("unknown", "unknown", "Certificate checking service is unavailable.")
	}
	if !jinja.Truthy(status.Value("haproxy_has")) {
		return status
	}
	var uncovered []string
	for _, n := range names {
		item, ok := pycompat.AsMap(items.Value(askedCertificateName(n)))
		if ok && !jinja.Truthy(item.Value("haproxy_has")) && item.Value("state") != "disabled" {
			uncovered = append(uncovered, n)
		}
	}
	if len(uncovered) > 0 {
		status = pycompat.CopyMap(status)
		status.Set("uncovered", pycompat.StrList(uncovered...))
	}
	return status
}

// siteCertificateNames are the names besides domain a visitor's browser may ask
// a certificate for, and the ones ordered for a Let's Encrypt certificate only.
func siteCertificateNames(eff *pycompat.Map, domain string) []string {
	names, _ := pycompat.AsList(eff.Value("alt_names"))
	if siteCertificateSource(eff) == "letsencrypt" {
		more, _ := pycompat.AsList(eff.Value("cert_alt_names"))
		names = slices.Concat(names, more)
	}
	var out []string
	for _, n := range names {
		name := strings.ToLower(pycompat.OrStr(n))
		if name != "" && name != strings.ToLower(domain) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// askedCertificateName is the name to ask certd about: it answers for host
// names only, and any host under a wildcard tells whether the wildcard is there.
func askedCertificateName(name string) string {
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		return "wildcard-check." + rest
	}
	return name
}

// siteCertificateSource is certificate_source, or what le_managed says on a
// site from before it.
func siteCertificateSource(site *pycompat.Map) string {
	source, _ := site.Value("certificate_source").(string)
	if source == "letsencrypt" || source == "external" || source == "internal" {
		return source
	}
	if le, has := site.Get("le_managed"); has && !jinja.Truthy(le) {
		return "external"
	}
	return "letsencrypt"
}

// GetWebsitesList is get_websites_list.
func (service *Service) GetWebsitesList() ([]any, error) {
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return nil, err
	}
	list, ok := pycompat.AsList(pycompat.OrValue(data.Value("sites"), []any{}))
	if !ok {
		return []any{}, nil
	}
	return list, nil
}

func siteIsPaused(site any) bool    { return pycompat.Get(site, "paused") == true }
func renewalIsPaused(site any) bool { return pycompat.Get(site, "cert_renewal_paused") == true }

// RenewalPausedDomains is renewal_paused_domains.
func (service *Service) RenewalPausedDomains() []string {
	set := map[string]bool{}
	list, _ := service.GetWebsitesList()
	for _, s := range list {
		if renewalIsPaused(s) && jinja.Truthy(pycompat.Get(s, "domain")) {
			set[strings.ToLower(pycompat.Strip(pycompat.Get(s, "domain")))] = true
		}
	}
	return haproxy.SortedKeys(set)
}

// SetSitePause is set_site_pause.
func (service *Service) SetSitePause(op *haproxy.Op, name, key string, paused, disableCertificate bool) (bool, string) {
	valid := false
	for _, k := range PauseKeys() {
		if k == key {
			valid = true
		}
	}
	if !valid {
		return false, "Unknown pause setting " + pycompat.Repr(key)
	}
	release, err := op.Lock("websites")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	list, err := service.GetWebsitesList()
	if err != nil {
		return false, err.Error()
	}
	for _, s := range list {
		site, ok := pycompat.AsMap(s)
		if !ok || !validation.PyEqual(site.Value("name"), name) {
			continue
		}
		updated := pycompat.CopyMap(site)
		if paused {
			updated.Set(key, true)
		} else {
			updated.Delete(key)
		}
		if key == "paused" {
			if paused && disableCertificate {
				updated.Set("certificate_disabled", true)
			} else if !paused {
				updated.Delete("certificate_disabled")
			}
		}
		if key == "paused" && !paused {
			var others []any
			for _, o := range list {
				if m, ok := pycompat.AsMap(o); ok && validation.PyEqual(m.Value("name"), name) {
					continue
				}
				others = append(others, o)
			}
			if c := service.siteIdentityConflict(updated, others, false); c != "" {
				return false, c
			}
			if c := service.resumeRefusal(updated); c != "" {
				return false, c
			}
		}
		return service.SaveSiteRaw(op, name, updated)
	}
	return false, fmt.Sprintf("Site %s was not found", pycompat.Repr(name))
}

// SiteRevision is site_revision ("" when absent).
func (service *Service) SiteRevision(name string) string {
	list, _ := service.GetWebsitesList()
	for _, s := range list {
		if m, ok := pycompat.AsMap(s); ok && pycompat.OrStr(m.Value("name")) == name {
			return haproxy.EntryRevision(m)
		}
	}
	return ""
}

// SyncRenewalPauses is sync_renewal_pauses.
func (service *Service) SyncRenewalPauses() *pycompat.Map {
	res, err := service.config.Clients.CertdSetRenewalPauses(service.RenewalPausedDomains())
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	return res
}

// ConfiguredGeoIPCountries is get_configured_geoip_countries.
func (service *Service) ConfiguredGeoIPCountries() []string {
	cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
	if err != nil {
		return nil
	}
	list, ok := pycompat.AsList(pycompat.OrValue(cv.Value("geoip_country_codes"), []any{}))
	if !ok {
		return []string{}
	}
	set := map[string]bool{}
	for _, v := range list {
		if s, ok := v.(string); ok {
			code := strings.ToUpper(strings.TrimSpace(s))
			if haproxy.IsoCountryRe.MatchString(code) {
				set[code] = true
			}
		}
	}
	return haproxy.SortedKeys(set)
}

func (service *Service) normalizeSiteGeoCountries(value any) ([]any, error) {
	if value == nil || value == "" {
		return []any{}, nil
	}
	list, ok := pycompat.AsList(value)
	if !ok {
		return nil, &validation.ValueError{Msg: "geo_countries must be a list of ISO alpha-2 country codes"}
	}
	if len(list) > 249 {
		return nil, &validation.ValueError{Msg: "geo_countries must contain at most 249 country codes"}
	}
	set := map[string]bool{}
	for _, r := range list {
		s, ok := r.(string)
		if !ok {
			return nil, &validation.ValueError{Msg: "geo_countries must contain only strings"}
		}
		code := strings.ToUpper(strings.TrimSpace(s))
		if !haproxy.IsoCountryRe.MatchString(code) {
			return nil, validation.ValueErr("Invalid GeoIP country code: %s", pycompat.Repr(s))
		}
		set[code] = true
	}
	normalized := haproxy.SortedKeys(set)
	available := map[string]bool{}
	for _, c := range service.ConfiguredGeoIPCountries() {
		available[c] = true
	}
	var unavailable []string
	for _, c := range normalized {
		if !available[c] {
			unavailable = append(unavailable, c)
		}
	}
	if len(unavailable) > 0 {
		return nil, &validation.ValueError{Msg: "Select these countries on the global GeoIP page first: " + strings.Join(unavailable, ", ")}
	}
	return pycompat.StrList(normalized...), nil
}

func (service *Service) untrustedClientCA(ca string) string {
	if trusted := service.ClientAuthCAIDs(); trusted != nil && !trusted[ca] {
		return fmt.Sprintf("The certificate authority %s is not trusted for client authentication. Enable it on the Certificates page first.", pycompat.Repr(ca))
	}
	return ""
}

// siteClientCARefusal is untrustedClientCA for a stored site.
func (service *Service) siteClientCARefusal(site *pycompat.Map) string {
	mode, ca := pycompat.OrStr(site.Value("mtls_mode")), pycompat.OrStr(site.Value("mtls_ca_id"))
	if mode != "optional" && mode != "required" || ca == "" {
		return ""
	}
	return service.untrustedClientCA(ca)
}

// resumeRefusal is what the editor would say about a site that comes back into
// service: its country or authority may have gone while it was not in use.
func (service *Service) resumeRefusal(site *pycompat.Map) string {
	if _, err := service.normalizeSiteGeoCountries(site.Value("geo_countries")); err != nil {
		return err.Error()
	}
	return service.siteClientCARefusal(site)
}

func normalizeNameList(value any, label string, limit int) ([]string, error) {
	if value == nil || value == "" {
		return nil, nil
	}
	var items []string
	switch x := value.(type) {
	case string:
		for _, p := range nameListSplitRe.Split(x, -1) {
			if p != "" {
				items = append(items, p)
			}
		}
	case []any:
		for _, r := range x {
			s, ok := r.(string)
			if !ok {
				return nil, validation.ValueErr("%s must contain only strings", label)
			}
			if t := strings.TrimSpace(s); t != "" {
				items = append(items, t)
			}
		}
	default:
		return nil, validation.ValueErr("%s must be a list of DNS names", label)
	}
	if len(items) > limit {
		return nil, validation.ValueErr("%s must contain at most %d names", label, limit)
	}
	return items, nil
}

func normalizeSiteAltNames(value any, domain string) ([]string, error) {
	raw, err := normalizeNameList(value, "alt_names", 100)
	if err != nil {
		return nil, err
	}
	var seen []string
	for _, r := range raw {
		name, err := validation.ValidateDomain(r, "alt_names", false)
		if err != nil {
			return nil, err
		}
		if name == domain || slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)
	}
	return seen, nil
}

func normalizeSiteCertAltNames(value any, allowWildcard bool, taken []string) ([]string, error) {
	raw, err := normalizeNameList(value, "cert_alt_names", 100)
	if err != nil {
		return nil, err
	}
	var seen []string
	for _, r := range raw {
		name, err := validation.ValidateDomain(r, "cert_alt_names", allowWildcard)
		if err != nil {
			return nil, err
		}
		if slices.Contains(taken, name) || slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)
	}
	return seen, nil
}

func sitesFromData(data *pycompat.Map) ([]any, bool) {
	return pycompat.AsList(pycompat.OrValue(data.Value("sites"), []any{}))
}

// AddSiteMinimal is add_site_minimal.
func (service *Service) AddSiteMinimal(op *haproxy.Op, name, domain, backendIP string, backendPort any, extra *pycompat.Map) (bool, string) {
	release, err := op.Lock("websites")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	backendIP = strings.TrimSpace(backendIP)
	portText := pycompat.OrStr(backendPort)
	if backendIP == "" && portText == "" {
		cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
		if err != nil {
			return false, err.Error()
		}
		if v, has := cv.Get("authelia_enabled"); has && v == false {
			return false, "Enable Authelia before creating a service site"
		}
		data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
		if err != nil {
			return false, err.Error()
		}
		sites, ok := sitesFromData(data)
		if !ok {
			sites = []any{}
		}
		gate := pycompat.NewMap("name", name, "domain", domain, "access_gate", true, "authelia_enabled", true, "allow_ips", []any{},
			"tcp_passthrough", false, "zero_trust", false, "redirect_to_https", true, "access_portal_enabled", true)
		startWithDefaultCertificateSource(gate, cv)
		if c := service.siteIdentityConflict(gate, sites, false); c != "" {
			return false, c
		}
		service.discardAccessPage(name)
		sites = append(sites, gate)
		data.Set("sites", sites)
		setDeletedSiteCertificateState(data, gate, false)
		dumped, err := dumpYAML(data)
		if err != nil {
			return false, "Failed to serialize YAML: " + err.Error()
		}
		ok, msg := service.config.Proxy.UpdateYAMLFile(op, "websites", dumped)
		if ok {
			release()
			_, message := service.syncGateRule(op, name, nil, []string{domain})
			return true, message
		}
		return ok, msg
	}
	port, err := pycompat.ParseInt(portText)
	if err != nil {
		return false, "backend_port must be a number"
	}
	if port < 1 || port > 65535 {
		return false, "backend_port must be between 1 and 65535"
	}
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return false, err.Error()
	}
	sites, ok := sitesFromData(data)
	if !ok {
		sites = []any{}
	}
	site := pycompat.NewMap("name", name, "domain", domain, "backend_ip", backendIP, "backend_port", port)
	if extra != nil {
		extra.Each(func(k, v any) {
			if v != nil {
				site.Set(k, v)
			}
		})
	}
	cv, configErr := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
	if jinja.Truthy(site.Value(backendsets.PresetField)) {
		if configErr != nil {
			return false, configErr.Error()
		}
		site.Set(backendsets.PortField, port)
		if err := backendsets.ApplyToSite(site, backendsets.FromVars(cv)); err != nil {
			return false, err.Error()
		}
	}
	if jinja.Truthy(site.Value("servers")) {
		site.Delete("backend_ip")
		site.Delete("backend_port")
	}
	if configErr == nil {
		startWithDefaultCertificateSource(site, cv)
	}
	if c := service.siteIdentityConflict(site, sites, false); c != "" {
		return false, c
	}
	sites = append(sites, site)
	data.Set("sites", sites)
	setDeletedSiteCertificateState(data, site, false)
	dumped, err := dumpYAML(data)
	if err != nil {
		return false, "Failed to serialize YAML: " + err.Error()
	}
	return service.config.Proxy.UpdateYAMLFile(op, "websites", dumped)
}

// startWithDefaultCertificateSource gives a new site without a certificate
// source the installation's default from site_defaults. Certificates are
// issued by the site's own source, and a site without one gets Let's
// Encrypt, which an internal-CA installation cannot use.
func startWithDefaultCertificateSource(site, config *pycompat.Map) {
	if source, _ := site.Value("certificate_source").(string); ValidCertificateSource(source) {
		return
	}
	defaults, _ := pycompat.AsMap(pycompat.OrValue(config.Value("site_defaults"), pyyaml.NewMap()))
	if defaults == nil {
		return
	}
	source, _ := defaults.Value("certificate_source").(string)
	if !ValidCertificateSource(source) {
		return
	}
	site.Set("certificate_source", source)
	site.Set("le_managed", source == "letsencrypt")
}

func ValidCertificateSource(source string) bool {
	return source == "letsencrypt" || source == "external" || source == "internal"
}

// DeleteSiteByName is delete_site_by_name.
func (service *Service) DeleteSiteByName(op *haproxy.Op, name string, disableCertificate bool) (bool, string) {
	release, err := op.Lock("websites")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	return service.deleteSiteByName(op, name, disableCertificate)
}

const DisabledSiteCertificatesKey = "disabled_site_certificates"

// setDeletedSiteCertificateState keeps the list of names whose certificates
// stay disabled after their site is deleted. An entry ends when a site takes
// the name again: from then on that site's own setting decides.
func setDeletedSiteCertificateState(data *pycompat.Map, site any, disabled bool) {
	set := map[string]bool{}
	old, _ := pycompat.AsList(data.Value(DisabledSiteCertificatesKey))
	for _, value := range old {
		set[pycompat.OrStr(value)] = true
	}
	names := []any{pycompat.Get(site, "domain")}
	for _, key := range []string{"alt_names", "aliases", "domains", "cert_alt_names"} {
		if list, ok := pycompat.AsList(pycompat.Get(site, key)); ok {
			names = append(names, list...)
		} else {
			names = append(names, pycompat.Get(site, key))
		}
	}
	for _, raw := range names {
		if name, err := validation.ValidateDomain(raw, "domain", true); err == nil {
			if disabled {
				set[name] = true
			} else {
				delete(set, name)
			}
		}
	}
	if len(set) == 0 {
		data.Delete(DisabledSiteCertificatesKey)
	} else {
		data.Set(DisabledSiteCertificatesKey, pycompat.StrList(haproxy.SortedKeys(set)...))
	}
}

func (service *Service) deleteSiteByName(op *haproxy.Op, name string, disableCertificate bool) (bool, string) {
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return false, err.Error()
	}
	sites, ok := sitesFromData(data)
	if !ok {
		return false, "Invalid websites.yml structure (expected a sites list)"
	}
	newSites := []any{}
	var removed any
	for _, s := range sites {
		if removed == nil && validation.PyEqual(pycompat.Get(s, "name"), name) {
			removed = s
			continue
		}
		newSites = append(newSites, s)
	}
	if removed == nil {
		return false, fmt.Sprintf("Site %s was not found", pycompat.Repr(name))
	}
	data.Set("sites", newSites)
	setDeletedSiteCertificateState(data, removed, disableCertificate)
	content, err := dumpYAML(data)
	if err != nil {
		return false, "Failed to serialize YAML: " + err.Error()
	}
	actor := ""
	if op != nil {
		actor = op.Actor
	}
	kept, err := service.config.Trash.TrashKeep(actor, "site", name, removed, nil)
	if err != nil {
		return false, "The entry could not be kept in the trash, so nothing was deleted: " + err.Error()
	}
	stored := service.discardAccessPage(name)
	if stored != "" {
		if err := service.config.Trash.TrashAnnotate(kept, pycompat.NewMap("access_page", stored)); err != nil {
			service.putAccessPageBack(name, stored)
			service.config.Trash.TrashDrop(kept)
			return false, "The entry could not be kept in the trash, so nothing was deleted: " + err.Error()
		}
	}
	ok, msg := service.config.Proxy.UpdateYAMLFile(op, "websites", content)
	if !ok {
		if service.config.Trash.TrashSettle(kept, service.siteInSource(name)) {
			return false, msg + " The site is gone from websites.yml all the same; it was kept in the trash."
		}
		if stored != "" && !service.putAccessPageBack(name, stored) {
			return false, msg + " Its access page could not be put back automatically."
		}
		return ok, msg
	}
	service.config.Trash.TrashCommit(kept)
	if disableCertificate {
		return true, siteConfigurationSaved + " The site was moved to the trash. Apply the configuration to disable its unused certificate and stop renewal."
	}
	return true, siteConfigurationSaved + " The site was moved to the trash and can be restored there."
}

func (service *Service) siteInSource(name string) bool {
	list, err := service.GetWebsitesList()
	if err != nil {
		return false
	}
	for _, s := range list {
		if m, ok := pycompat.AsMap(s); ok && validation.PyEqual(m.Value("name"), name) {
			return true
		}
	}
	return false
}

func (service *Service) putAccessPageBack(name, stored string) bool {
	ok, err := service.config.RestorePortal(name, stored)
	if err != nil {
		log.Printf("The access page of site %s could not be put back", pycompat.Repr(name))
		return false
	}
	return ok
}

// RestoreSite is restore_site.
func (service *Service) RestoreSite(op *haproxy.Op, entry, extra *pycompat.Map) (bool, string, *pycompat.Map) {
	info := pyyaml.NewMap()
	page := pycompat.StrOrEmpty(pycompat.Get(pycompat.OrValue(extra, pyyaml.NewMap()), "access_page"))
	release, err := op.Lock("websites")
	if err != nil {
		return false, err.Error(), info
	}
	var ok, pageOnly bool
	var msg string
	func() {
		defer release()
		cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
		if err != nil {
			msg = err.Error()
			return
		}
		if entry.Value("access_gate") == true {
			if v, has := cv.Get("authelia_enabled"); has && v == false {
				msg = "Enable Authelia before restoring a service site"
				return
			}
		}
		data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
		if err != nil {
			msg = err.Error()
			return
		}
		sites, isList := sitesFromData(data)
		if !isList {
			msg = "Invalid websites.yml structure (expected a sites list)"
			return
		}
		// The deletion of an access page took its text and files at once. When
		// the site itself came back another way, they are still in the trash.
		if entry.Value("access_gate") == true && page != "" && slices.ContainsFunc(sites, func(s any) bool {
			return pycompat.Get(s, "access_gate") == true && validation.PyEqual(pycompat.Get(s, "name"), entry.Value("name"))
		}) && service.config.RestoreTrashedPortal(pycompat.StrOrEmpty(entry.Value("name")), page) == "restored" {
			ok, pageOnly = true, true
			msg = "The site was there already and keeps its present settings; only the text and files of its access page were put back."
			info.Set("page_only", true)
			info.Set("warning", msg)
			return
		}
		if c := service.siteIdentityConflict(entry, sites, false); c != "" {
			msg = c
			return
		}
		// Without the country nothing at all can be applied, not even a paused site.
		if _, err := service.normalizeSiteGeoCountries(entry.Value("geo_countries")); err != nil {
			msg = err.Error()
			return
		}
		presets := backendsets.FromVars(cv)
		var warning string
		entry, warning = backendsets.Refresh(entry, presets, func(e *pycompat.Map) error { return backendsets.ApplyToSite(e, presets) })
		if refusal := service.siteClientCARefusal(entry); refusal != "" && entry.Value("paused") != true {
			entry = pycompat.CopyMap(entry)
			entry.Set("paused", true)
			warning = strings.TrimSpace(warning + " The site came back paused. " + refusal)
		}
		info.Set("warning", warning)
		sites = append(sites, entry)
		data.Set("sites", sites)
		setDeletedSiteCertificateState(data, entry, false)
		dumped, dumpErr := dumpYAML(data)
		if dumpErr != nil {
			msg = "Failed to serialize YAML: " + dumpErr.Error()
			return
		}
		ok, msg = service.config.Proxy.UpdateYAMLFile(op, "websites", dumped)
		if ok && page != "" {
			info.Set("access_page", service.config.RestoreTrashedPortal(pycompat.StrOrEmpty(entry.Value("name")), page))
		}
	}()
	if !ok || pageOnly {
		return ok, msg, info
	}
	if entry.Value("access_gate") == true {
		domain := pycompat.StrOrEmpty(entry.Value("domain"))
		names := []string{domain}
		if alt, isList := pycompat.AsList(pycompat.OrValue(entry.Value("alt_names"), []any{})); isList {
			for _, a := range alt {
				if pycompat.Strip(a) != "" {
					names = append(names, pycompat.Strip(a))
				}
			}
		}
		ruleOK, message := service.syncGateRule(op, pycompat.StrOrEmpty(entry.Value("name")), nil, names)
		if !ruleOK {
			info.Set("warning", strings.TrimSpace(pycompat.OrStr(info.Value("warning"))+" "+gateRuleWarning))
		}
		return true, message, info
	}
	return ok, msg, info
}

func (service *Service) discardAccessPage(name string) string {
	stored, err := service.config.DiscardPortal(name)
	if err != nil {
		log.Printf("The access-page storage of site %s could not be set aside", pycompat.Repr(name))
		return ""
	}
	return stored
}

// SitesAndDefaultsForUI is get_sites_and_defaults_for_ui.
func (service *Service) SitesAndDefaultsForUI() (*pycompat.Map, []any, error) {
	cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
	if err != nil {
		return nil, nil, err
	}
	defaults, ok := pycompat.AsMap(pycompat.OrValue(cv.Value("site_defaults"), pyyaml.NewMap()))
	if !ok {
		defaults = pyyaml.NewMap()
	}
	sites, err := service.GetWebsitesList()
	if err != nil {
		return nil, nil, err
	}
	var ui []any
	for _, s := range sites {
		effV, err := jinja.CombineFilter(nil, defaults, []any{s}, pycompat.NewMap("recursive", true))
		if err != nil {
			return nil, nil, err
		}
		eff := effV.(*pycompat.Map)
		ui = append(ui, pycompat.NewMap("raw", s, "effective", eff, "cert", service.CertStatusForSite(eff)))
	}
	if ui == nil {
		ui = []any{}
	}
	return defaults, ui, nil
}

// SiteRawAndEffective is get_site_raw_and_effective.
func (service *Service) SiteRawAndEffective(name string) (*pycompat.Map, *pycompat.Map, *pycompat.Map, error) {
	cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
	if err != nil {
		return nil, nil, nil, err
	}
	defaults, ok := pycompat.AsMap(pycompat.OrValue(cv.Value("site_defaults"), pyyaml.NewMap()))
	if !ok {
		defaults = pyyaml.NewMap()
	}
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return nil, nil, nil, err
	}
	sites, ok := sitesFromData(data)
	if !ok {
		sites = []any{}
	}
	for _, s := range sites {
		if validation.PyEqual(pycompat.Get(s, "name"), name) {
			effV, err := jinja.CombineFilter(nil, defaults, []any{s}, pycompat.NewMap("recursive", true))
			if err != nil {
				return nil, nil, nil, err
			}
			raw, _ := pycompat.AsMap(s)
			return defaults, raw, effV.(*pycompat.Map), nil
		}
	}
	return defaults, nil, nil, nil
}

// editorKeys are the settings of a site the editor shows and sends. One of
// these missing from what it sent was cleared there.
var editorKeys = map[string]bool{
	"name": true, "domain": true, "alt_names": true, "tcp_passthrough": true,
	"backend_ip": true, "backend_port": true, "backend_host": true, "servers": true,
	"servers_preset": true, "servers_preset_port": true, "servers_preset_id": true,
	"backend_ssl": true, "backend_ssl_verify": true, "tcp_check": true, "health_uri": true, "health_status": true,
	"balance": true, "sticky": true, "cookie_name": true, "cookie_attrs": true, "http_reuse": true,
	"session_timeout": true, "http_keepalive_timeout": true, "prefer_last_server": true,
	"redirect_to_https": true, "authelia_enabled": true, "zero_trust": true, "maintenance": true, "compress": true,
	"hsts": true, "default_favicon": true, "allow_ips": true, "mtls_mode": true, "mtls_ca_id": true,
	"max_req_rate": true, "rate_ban": true, "err_limit": true, "err_window": true, "err_size": true,
	"err_ignore_rules": true, "err_exclude": true,
	"geo": true, "geo_mode": true, "geo_countries": true,
	"certificate_source": true, "le_managed": true, "external_ca_id": true, "dns_profile": true,
	"cert_alt_names": true, "key_types": true,
	"alert_enabled": true, "alert_mode": true, "alert_after": true, "alert_email": true, "alert_slow_ms": true,
	// The save looks at these by itself.
	"paused": true, "cert_renewal_paused": true, "certificate_disabled": true,
}

// KeepUnshownSettings returns site with the settings of the stored entry the
// editor does not show: a header or a CA file written by hand must survive a
// change of something else. That holds for a passthrough site too, where they
// mean nothing: the page says nothing about them, so it does not drop them.
func KeepUnshownSettings(site, stored *pycompat.Map) *pycompat.Map {
	out := pycompat.CopyMap(site)
	if stored != nil {
		stored.Each(func(k, v any) {
			key, isText := k.(string)
			if _, sent := out.Get(k); !sent && isText && !editorKeys[key] {
				out.Set(k, v)
			}
		})
	}
	// "geo" is how geo_disable is written now, and geo_disable would win.
	if _, has := out.Get("geo"); has || !jinja.Truthy(out.Value("geo_disable")) {
		out.Delete("geo_disable")
	}
	return out
}

// SaveSiteFromJSON is save_site_from_json; a StaleEntry error on a stale revision.
func (service *Service) SaveSiteFromJSON(op *haproxy.Op, siteV any, originalName string, expectedRevision any) (bool, string, error) {
	release, err := op.Lock("websites")
	if err != nil {
		return false, "", err
	}
	defer release()
	site, ok := pycompat.AsMap(siteV)
	if !ok {
		return false, "Invalid site format (expected a JSON object)", nil
	}
	name, err := validation.ValidateIdentifier(pycompat.OrValue(site.Value("name"), site.Value("domain")), "name")
	if err != nil {
		return false, err.Error(), nil
	}
	domain, err := validation.ValidateDomain(pycompat.OrValue(site.Value("domain"), name), "domain", false)
	if err != nil {
		return false, err.Error(), nil
	}
	out := pycompat.CopyMap(site)
	out.Set("name", name)
	out.Set("domain", domain)
	geo, err := service.normalizeSiteGeoCountries(out.Value("geo_countries"))
	if err != nil {
		return false, err.Error(), nil
	}
	if len(geo) > 0 {
		out.Set("geo_countries", geo)
	} else {
		out.Delete("geo_countries")
	}
	source := pycompat.OrStr(out.Value("certificate_source"))
	if source != "letsencrypt" && source != "external" && source != "internal" {
		le, has := out.Get("le_managed")
		if !has {
			le = true
		}
		if jinja.Truthy(le) {
			source = "letsencrypt"
		} else {
			source = "external"
		}
	}
	out.Set("certificate_source", source)
	out.Set("le_managed", source == "letsencrypt")
	alt, err := normalizeSiteAltNames(out.Value("alt_names"), domain)
	if err != nil {
		return false, err.Error(), nil
	}
	if len(alt) > 0 {
		out.Set("alt_names", pycompat.StrList(alt...))
	} else {
		out.Delete("alt_names")
	}
	dnsProfile := ""
	if source == "letsencrypt" {
		dnsProfile = strings.ToLower(pycompat.OrStr(out.Value("dns_profile")))
		if dnsProfile != "" && !validation.DnsProfileRe.MatchString(dnsProfile) {
			return false, "Invalid DNS provider profile name", nil
		}
	}
	if dnsProfile != "" {
		out.Set("dns_profile", dnsProfile)
	} else {
		out.Delete("dns_profile")
	}
	certAlt, err := normalizeSiteCertAltNames(out.Value("cert_alt_names"), dnsProfile != "", append([]string{domain}, alt...))
	if err != nil {
		return false, err.Error(), nil
	}
	if len(certAlt) > 0 {
		if source == "external" {
			return false, "Extra certificate names do not apply to an external certificate authority", nil
		}
		out.Set("cert_alt_names", pycompat.StrList(certAlt...))
	} else {
		out.Delete("cert_alt_names")
	}
	allow, err := normalizeAllowIPs(out.Value("allow_ips"))
	if err != nil {
		return false, err.Error(), nil
	}
	if len(allow) > 0 {
		out.Set("allow_ips", allow)
	} else {
		out.Delete("allow_ips")
	}
	mtls := strings.ToLower(pycompat.OrStr(pycompat.OrValue(out.Value("mtls_mode"), "disabled")))
	if mtls != "disabled" && mtls != "optional" && mtls != "required" {
		return false, "Client certificate mode must be disabled, optional or required", nil
	}
	if mtls == "disabled" {
		out.Delete("mtls_mode")
		out.Delete("mtls_ca_id")
	} else {
		ca := strings.ToLower(pycompat.OrStr(out.Value("mtls_ca_id")))
		if ca == "" {
			return false, "Select a certificate authority for client certificates", nil
		}
		if !validation.CaIDRe.MatchString(ca) {
			return false, "Invalid client certificate authority identifier", nil
		}
		if refusal := service.untrustedClientCA(ca); refusal != "" {
			return false, refusal, nil
		}
		out.Set("mtls_mode", mtls)
		out.Set("mtls_ca_id", ca)
	}
	if source == "external" {
		ext := strings.ToLower(pycompat.OrStr(out.Value("external_ca_id")))
		if ext == "" {
			return false, "Select an imported external certificate authority", nil
		}
		bad := pycompat.Len(ext) > 120 || ext == "." || ext == ".."
		for _, r := range ext {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789._-", r) {
				bad = true
			}
		}
		if bad {
			return false, "Invalid external certificate authority identifier", nil
		}
		out.Set("external_ca_id", ext)
	} else {
		out.Delete("external_ca_id")
	}
	cv, err := haproxy.LoadYAML(service.config.Proxy.ConfigYAML)
	if err != nil {
		return false, "", err
	}
	if err := backendsets.ApplyToSite(out, backendsets.FromVars(cv)); err != nil {
		return false, err.Error(), nil
	}
	var cleaned []any
	if servers, ok := pycompat.AsList(out.Value("servers")); ok {
		for i, s := range servers {
			idx := i + 1
			srv, ok := pycompat.AsMap(s)
			if !ok {
				continue
			}
			host := pycompat.OrStr(srv.Value("host"))
			if host == "" {
				continue
			}
			host, err := validation.ValidateHost(host, fmt.Sprintf("servers[%d].host", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			port, err := validation.ValidatePort(srv.Value("port"), fmt.Sprintf("servers[%d].port", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			backup := jinja.Truthy(srv.Value("backup"))
			sname := pycompat.OrStr(srv.Value("name"))
			if sname == "" {
				if backup {
					sname = fmt.Sprintf("backup%d", idx)
				} else {
					sname = fmt.Sprintf("srv%d", idx)
				}
			}
			sname, err = validation.ValidateIdentifier(sname, fmt.Sprintf("servers[%d].name", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			so := pycompat.NewMap("name", sname, "host", host, "port", port)
			if backup {
				so.Set("backup", true)
			}
			if w, has := srv.Get("weight"); has && w != nil && w != "" {
				if n, err := pycompat.Int(w); err == nil {
					so.Set("weight", n)
				}
			}
			cleaned = append(cleaned, so)
		}
	}
	if len(cleaned) > 0 {
		out.Set("servers", cleaned)
		if len(cleaned) > 1 {
			out.Delete("backend_ip")
			out.Delete("backend_port")
		}
	}
	bip := pycompat.OrStr(out.Value("backend_ip"))
	bport := out.Value("backend_port")
	if bip != "" && bport != nil {
		h, err := validation.ValidateHost(bip, "backend_ip")
		if err != nil {
			return false, err.Error(), nil
		}
		p, err := validation.ValidatePort(bport, "backend_port")
		if err != nil {
			return false, err.Error(), nil
		}
		if len(cleaned) == 1 {
			only := cleaned[0].(*pycompat.Map)
			if only.Value("host") != h || !validation.PyEqual(only.Value("port"), p) {
				return false, fmt.Sprintf("The server list has '%v:%v', but backend_ip and backend_port have '%v:%v'. HAProxy uses the list, so enter the same address in both.",
					only.Value("host"), only.Value("port"), h, p), nil
			}
		}
		out.Set("backend_ip", h)
		out.Set("backend_port", p)
	} else {
		out.Delete("backend_ip")
		out.Delete("backend_port")
	}
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return false, "", err
	}
	sites, ok := sitesFromData(data)
	if !ok {
		return false, "Invalid websites.yml structure (expected a sites list)", nil
	}
	orig := strings.TrimSpace(originalName)
	var previous *pycompat.Map
	for _, s := range sites {
		if m, ok := pycompat.AsMap(s); ok && pycompat.OrStr(m.Value("name")) == orig {
			previous = m
			break
		}
	}
	prevVal := func(k string) any {
		if previous == nil {
			return nil
		}
		return previous.Value(k)
	}
	if orig != "" {
		var prevEntry any
		if previous != nil && previous.Len() > 0 {
			prevEntry = previous
		}
		if err := haproxy.CheckEntryRevision(prevEntry, expectedRevision, "This site"); err != nil {
			return false, "", err
		}
	}
	out = KeepUnshownSettings(out, previous)
	for _, key := range PauseKeys() {
		if _, has := site.Get(key); !has {
			if prevVal(key) == true {
				out.Set(key, true)
			}
		} else if site.Value(key) == true {
			out.Set(key, true)
		} else {
			out.Delete(key)
		}
	}
	if out.Value("paused") != true {
		out.Delete("certificate_disabled")
	}
	var others []any
	for _, s := range sites {
		m, isMap := pycompat.AsMap(s)
		if orig == "" || !isMap || pycompat.OrStr(m.Value("name")) != orig {
			others = append(others, s)
		}
	}
	// A site that starts or stops being a passthrough one takes other names in haproxy.cfg.
	inService := prevVal("name") == name && prevVal("paused") != true &&
		jinja.Truthy(prevVal("tcp_passthrough")) == jinja.Truthy(out.Value("tcp_passthrough"))
	if c := service.siteIdentityConflict(out, others, inService); c != "" {
		return false, c, nil
	}
	if orig == "" {
		sites = append(sites, out)
	} else {
		replaced := false
		for i, s := range sites {
			if pycompat.OrStr(pycompat.Get(s, "name")) == orig {
				sites[i] = out
				replaced = true
				break
			}
		}
		if !replaced {
			return false, fmt.Sprintf("Site %s was not found", pycompat.Repr(orig)), nil
		}
	}
	data.Set("sites", sites)
	setDeletedSiteCertificateState(data, out, false)
	dumped, dumpErr := dumpYAML(data)
	if dumpErr != nil {
		return false, "Failed to serialize YAML: " + dumpErr.Error(), nil
	}
	ok, msg := service.config.Proxy.UpdateYAMLFile(op, "websites", dumped)
	if !ok {
		return ok, msg, nil
	}
	if out.Value("access_gate") == true {
		release()
		names := []string{domain}
		if alts, isList := pycompat.AsList(pycompat.OrValue(out.Value("alt_names"), []any{})); isList {
			for _, a := range alts {
				if pycompat.Strip(a) != "" {
					names = append(names, pycompat.Strip(a))
				}
			}
		}
		ruleOK, ruleMsg := service.ensureAccessGateAutheliaRule(op, names)
		return true, withGateRuleOutcome(domain, ruleOK, ruleMsg), nil
	}
	return ok, msg, nil
}

// GateRuleAdded is AutheliaCarryRules' note for a new one_factor rule.
const GateRuleAdded = "rule added"

// syncGateRule brings the access rules in line with a saved access page.
func (service *Service) syncGateRule(op *haproxy.Op, name string, before *pycompat.Map, names []string) (bool, string) {
	if service.config.AutheliaCarryRules == nil {
		ok, msg := service.ensureAccessGateAutheliaRule(op, names)
		return ok, withGateRuleOutcome(names[0], ok, msg)
	}
	_, _, saved, err := service.SiteRawAndEffective(name)
	if err != nil || saved == nil {
		return false, withGateRuleOutcome(names[0], false, "the saved page could not be read")
	}
	ok, note := service.config.AutheliaCarryRules(op, before, saved)
	if !ok || note == "" || note == GateRuleAdded {
		return ok, withGateRuleOutcome(names[0], ok, note)
	}
	return true, siteConfigurationSaved + " " + note
}

const siteConfigurationSaved = "The site configuration was saved."

func withGateRuleOutcome(domain string, ruleOK bool, ruleMsg string) string {
	if !ruleOK {
		return fmt.Sprintf("%s Note: the Authelia login rule for the gate could not be added automatically (%s); add a one_factor rule for %s on the Authelia access rules page.", siteConfigurationSaved, ruleMsg, domain)
	}
	if ruleMsg == "rule added" {
		return siteConfigurationSaved + " Authelia now has a one_factor access rule for this page. Authelia was restarted, so the rule is already active."
	}
	if strings.HasPrefix(ruleMsg, "rule saved") {
		return fmt.Sprintf("%s The Authelia access rule for this gate was saved, but Authelia could not be restarted to load it; restart it on the Authelia page (%s).", siteConfigurationSaved, ruleMsg)
	}
	return siteConfigurationSaved
}

func (service *Service) ensureAccessGateAutheliaRule(op *haproxy.Op, domains []string) (bool, string) {
	if service.config.AutheliaLoadRules == nil || service.config.AutheliaSaveRules == nil || service.config.AutheliaRequest == nil {
		return false, "authelia rules helper unavailable: not ported"
	}
	text, err := service.config.AutheliaLoadRules()
	if err != nil {
		return false, "cannot read current rules: " + err.Error()
	}
	v, err := pyyaml.Load([]byte(text))
	if err != nil {
		return false, "cannot read current rules: " + haproxy.PyYAMLErrorText(err)
	}
	rules, ok := pycompat.AsList(v)
	if !ok || !jinja.Truthy(v) {
		rules = []any{}
	}
	covered := func(dom string) bool {
		for _, r := range rules {
			rule, ok := pycompat.AsMap(r)
			if !ok {
				continue
			}
			rd := rule.Value("domain")
			names, isList := pycompat.AsList(rd)
			if !isList {
				names = []any{rd}
			}
			for _, n := range names {
				if strings.ToLower(pycompat.Strip(n)) == strings.ToLower(dom) {
					return true
				}
			}
		}
		return false
	}
	var missing []string
	for _, d := range domains {
		if d != "" && !covered(d) {
			missing = append(missing, d)
		}
	}
	if len(missing) == 0 {
		return true, "already present"
	}
	updated := append([]any{}, rules...)
	for _, d := range missing {
		updated = append(updated, pycompat.NewMap("domain", d, "policy", "one_factor"))
	}
	dumped, err := dumpYAML(updated)
	if err != nil {
		return false, "Failed to serialize Authelia rules: " + err.Error()
	}
	ok, msg := service.config.AutheliaSaveRules(op, dumped, rules)
	if !ok {
		return ok, msg
	}
	restart, err := service.config.AutheliaRequest(pycompat.NewMap("action", "restart"))
	if err != nil {
		return true, "rule saved; restart Authelia to activate it (" + err.Error() + ")"
	}
	if !jinja.Truthy(restart.Value("ok")) {
		return true, "rule saved; restart Authelia to activate it (" + jinja.Str(pycompat.OrValue(restart.Value("error"), "restart failed")) + ")"
	}
	return true, "rule added"
}

// SaveSiteRaw is save_site_raw.
func (service *Service) SaveSiteRaw(op *haproxy.Op, name string, newSite *pycompat.Map) (bool, string) {
	release, err := op.Lock("websites")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	return service.SaveSiteRawLocked(op, name, newSite)
}

// SaveAccessSiteIdentity is save_access_site_identity; backend is (address, port) or nil.
func (service *Service) SaveAccessSiteIdentity(op *haproxy.Op, name string, domain any, paused bool, expectedRevision any, del bool, backend []any, disableCertificate bool) (bool, string, error) {
	release, err := op.Lock("websites")
	if err != nil {
		return false, "", err
	}
	defer release()
	_, raw, eff, err := service.SiteRawAndEffective(name)
	if err != nil {
		return false, "", err
	}
	if raw == nil || eff.Value("access_gate") != true {
		return false, "Access page not found", nil
	}
	if !jinja.Truthy(expectedRevision) {
		return false, "Reload the service site before saving", nil
	}
	if err := haproxy.CheckEntryRevision(raw, expectedRevision, "This site"); err != nil {
		return false, "", err
	}
	if del {
		ok, msg := service.deleteSiteByName(op, name, disableCertificate)
		return ok, msg, nil
	}
	d, err := validation.ValidateDomain(domain, "domain", false)
	if err != nil {
		return false, err.Error(), nil
	}
	updated := pycompat.CopyMap(raw)
	updated.Set("domain", d)
	if paused {
		updated.Set("paused", true)
		if disableCertificate {
			updated.Set("certificate_disabled", true)
		} else {
			updated.Delete("certificate_disabled")
		}
	} else {
		updated.Delete("paused")
		updated.Delete("certificate_disabled")
	}
	if backend != nil {
		if !jinja.Truthy(raw.Value("backend_ip")) || jinja.Truthy(raw.Value("servers")) {
			return false, "This service site has no single backend of its own to change", nil
		}
		h, err := validation.ValidateHost(pycompat.OrStr(backend[0]), "backend_ip")
		if err != nil {
			return false, err.Error(), nil
		}
		p, err := validation.ValidatePort(backend[1], "backend_port")
		if err != nil {
			return false, err.Error(), nil
		}
		updated.Set("backend_ip", h)
		updated.Set("backend_port", p)
	}
	list, _ := service.GetWebsitesList()
	var others []any
	for _, s := range list {
		if !validation.PyEqual(pycompat.Get(s, "name"), name) {
			others = append(others, s)
		}
	}
	resumed := raw.Value("paused") == true && !paused
	if c := service.siteIdentityConflict(updated, others, !resumed); c != "" {
		return false, c, nil
	}
	if resumed {
		if c := service.resumeRefusal(updated); c != "" {
			return false, c, nil
		}
	}
	ok, message := service.SaveSiteRawLocked(op, name, updated)
	if ok && !validation.PyEqual(d, raw.Value("domain")) {
		release()
		_, message = service.syncGateRule(op, name, eff, []string{d})
	}
	return ok, message, nil
}

// SaveSiteRawLocked saves under the caller’s existing websites lock.
func (service *Service) SaveSiteRawLocked(op *haproxy.Op, name string, newSite *pycompat.Map) (bool, string) {
	data, err := haproxy.LoadYAML(service.config.Proxy.WebsitesYAML)
	if err != nil {
		return false, err.Error()
	}
	sites, ok := sitesFromData(data)
	if !ok {
		return false, "Invalid websites.yml structure (expected a sites list)"
	}
	newSites := []any{}
	found := false
	for _, s := range sites {
		if validation.PyEqual(pycompat.Get(s, "name"), name) {
			newSites = append(newSites, newSite)
			found = true
		} else {
			newSites = append(newSites, s)
		}
	}
	if !found {
		return false, fmt.Sprintf("Site %s was not found", pycompat.Repr(name))
	}
	data.Set("sites", newSites)
	setDeletedSiteCertificateState(data, newSite, false)
	dumped, err := dumpYAML(data)
	if err != nil {
		return false, "Failed to serialize YAML: " + err.Error()
	}
	return service.config.Proxy.UpdateYAMLFile(op, "websites", dumped)
}

// uncoveredRetry is how long an apply leaves a certificate alone after it could
// not be extended: Let's Encrypt allows five failures an hour for a name.
const uncoveredRetry = 15 * time.Minute

var (
	uncoveredMu       sync.Mutex
	uncoveredFailures = map[string]time.Time{}
)

// coverNames gets a certificate for the names of a site its valid one lacks.
// The site works under its other names, so a failure is a warning: one name
// whose DNS is not there yet must not hold back every other change.
func (service *Service) coverNames(eff, cert *pycompat.Map, domain, source string, uncovered []any, issue func() *pycompat.Map) (action, warning *pycompat.Map) {
	names := make([]string, len(uncovered))
	for i, n := range uncovered {
		names[i] = jinja.Str(n)
	}
	params := pycompat.NewMap("domain", domain, "names", strings.Join(names, ", "))
	warn := func(text string) *pycompat.Map { return pycompat.NewMap("message", text, "params", params) }
	own := jinja.Truthy(cert.Value("own_certificate")) && !(source == "internal" && jinja.Truthy(cert.Value("internal_certificate")))
	switch {
	case jinja.Truthy(cert.Value("standby_certificate")):
		return nil, warn(uncoveredStandby)
	case source == "external" || own:
		// Whatever the site's setting says: an order nobody asked for must not
		// replace a certificate the operator installed.
		return nil, warn(uncoveredExternal)
	}
	key := domain + " " + strings.Join(names, " ")
	uncoveredMu.Lock()
	failed, known := uncoveredFailures[key]
	uncoveredMu.Unlock()
	if known && time.Since(failed) < uncoveredRetry {
		return nil, warn(uncoveredLater)
	}
	res := issue()
	action = pycompat.NewMap("domain", domain, "result", res, "blocking", false)
	issued, covered := jinja.Truthy(res.Value("ok")), false
	if issued {
		_, still := service.CertStatusForSite(eff).Get("uncovered")
		covered = !still
	}
	uncoveredMu.Lock()
	defer uncoveredMu.Unlock()
	if covered {
		delete(uncoveredFailures, key)
		return action, nil
	}
	uncoveredFailures[key] = time.Now()
	if issued {
		return action, warn(uncoveredStill)
	}
	params.Set("error", pycompat.TruncateRunes(jinja.Str(pycompat.OrValue(res.Value("message"), res.Value("error"), "unknown error")), 400))
	return action, warn(uncoveredFailed)
}

const (
	uncoveredExternal = "The certificate of {domain} does not cover {names}. Upload one that does; until then browsers warn visitors of these addresses."
	uncoveredStandby  = "{domain} is on a standby certificate, which does not cover {names}. Browsers warn visitors of these addresses until the site is back on its own certificate."
	uncoveredStill    = "A new certificate was issued for {domain}, but the one in use still does not cover {names}. Check the certificates page."
	uncoveredFailed   = "The certificate of {domain} does not cover {names}, and a new one could not be issued: {error}"
	uncoveredLater    = "The certificate of {domain} does not cover {names}. The last attempt to issue a new one failed less than 15 minutes ago; it is repeated with a later apply."
)

// EnsureCertsBeforeApply is ensure_certs_before_apply.
func (service *Service) EnsureCertsBeforeApply() (*pycompat.Map, error) {
	_, ui, err := service.SitesAndDefaultsForUI()
	if err != nil {
		return nil, err
	}
	actions, warnings := []any{}, []any{}
	for _, it := range ui {
		item := it.(*pycompat.Map)
		eff, _ := pycompat.AsMap(pycompat.OrValue(item.Value("effective"), pyyaml.NewMap()))
		raw, _ := pycompat.AsMap(pycompat.OrValue(item.Value("raw"), pyyaml.NewMap()))
		if eff == nil {
			eff = pyyaml.NewMap()
		}
		if raw == nil {
			raw = pyyaml.NewMap()
		}
		if jinja.Truthy(eff.Value("tcp_passthrough")) || siteIsPaused(raw) || renewalIsPaused(raw) {
			continue
		}
		source := siteCertificateSource(raw)
		domain := pycompat.OrValue(eff.Value("domain"), eff.Value("name"))
		issue := func() *pycompat.Map {
			alts, _ := pycompat.AsList(pycompat.OrValue(eff.Value("alt_names"), []any{}))
			switch source {
			case "letsencrypt":
				certAlts, _ := pycompat.AsList(pycompat.OrValue(eff.Value("cert_alt_names"), []any{}))
				return service.config.Clients.CertdIssue(jinja.Str(domain), slices.Concat(alts, certAlts), pycompat.OrValue(eff.Value("key_types"), []any{}),
					pycompat.StrOrEmpty(eff.Value("dns_profile")), nil)
			case "internal":
				return service.config.Clients.CertdIssueInternal(jinja.Str(domain), alts)
			}
			return pycompat.NewMap("ok", false, "error", "The site uses an external certificate authority, but no valid server certificate is installed. Upload its certificate, chain, and matching private key before applying HAProxy.")
		}
		cert := service.CertStatusForSite(eff)
		state := cert.Value("state")
		if uncovered, _ := pycompat.AsList(cert.Value("uncovered")); len(uncovered) > 0 && state != "expired" && !(source == "internal" && state == "warning") {
			action, warning := service.coverNames(eff, cert, jinja.Str(domain), source, uncovered, issue)
			if action != nil {
				actions = append(actions, action)
			}
			if warning != nil {
				warnings = append(warnings, warning)
			}
			continue
		}
		if state == "missing" || state == "expired" || (source == "internal" && state == "warning") {
			res := issue()
			actions = append(actions, pycompat.NewMap("domain", domain, "result", res))
			if !jinja.Truthy(res.Value("ok")) {
				return pycompat.NewMap("ok", false, "actions", actions), nil
			}
		}
	}
	actions = append(actions, service.config.SignInCertificates()...)
	return pycompat.NewMap("ok", true, "actions", actions, "warnings", warnings), nil
}

func dumpYAML(data any) (string, error) {
	return pyyaml.Dump(data, pyyaml.Options{AllowUnicode: true})
}

var templateNames = map[string]bool{"admin": true, "authelia": true, "authelia_extra": true, "access_granted": true,
	"access_portal": true, "maintenance": true, "stats": true, "http_challenge": true, "tls_terminator": true}

var templateTLSNameRe = regexp.MustCompile(`^tls_mtls_[0-9]+$`)

// A passthrough site x has the condition sni_x; these are the ones of the
// router itself, sni_found and sni_mtls_1.
var templateSNINameRe = regexp.MustCompile(`^mtls_[0-9]+$`)

// templateUsesName: haproxy.cfg has a backend, a table or a condition of its
// own under the site's name. A site already in service under a name that only
// some configurations use keeps it.
func (service *Service) templateUsesName(site *pycompat.Map, inService bool) bool {
	id := validation.HAProxyName(site.Value("name"))
	passthrough := jinja.Truthy(site.Value("tcp_passthrough"))
	if id == "other" && !jinja.Truthy(site.Value("allow_ips")) || passthrough && id == "found" {
		return true
	}
	if !inService && (templateNames[id] || templateTLSNameRe.MatchString(id) || passthrough && templateSNINameRe.MatchString(id)) {
		return true
	}
	proxy, isTCP := strings.CutPrefix(validation.SiteBackendName(site), "tcp_")
	if !isTCP {
		return false
	}
	data, err := haproxy.LoadYAML(service.config.Proxy.TCPYAML)
	if err != nil {
		return false
	}
	list, _ := pycompat.AsList(pycompat.OrValue(data.Value("tcp_proxies"), data.Value("tcp")))
	return slices.ContainsFunc(list, func(p any) bool { return validation.HAProxyName(pycompat.Get(p, "name")) == proxy })
}

// siteIdentityConflict: inService is a site that runs under this name already.
func (service *Service) siteIdentityConflict(site *pycompat.Map, others []any, inService bool) string {
	if site.Value("paused") != true && service.templateUsesName(site, inService) {
		return fmt.Sprintf("Choose another name: %s is a name the HAProxy configuration uses itself.", pycompat.Repr(site.Value("name")))
	}
	return validation.SiteIdentityConflict(site, others, service.config.PortalConflict)
}
