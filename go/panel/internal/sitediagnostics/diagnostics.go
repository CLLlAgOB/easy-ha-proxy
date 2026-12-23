package sitediagnostics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/sites"
	"easy-ha-proxy/panel/shared/pycompat"
)

type Service struct {
	ConfigYAML string
	LookupHost func(context.Context, string) ([]string, error)
	Dial       func(context.Context, string, string) (net.Conn, error)
}

func (service Service) lookupSorted(host string) ([]string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	lookup := service.LookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, true, nil
		}
		return nil, false, err
	}
	sort.Strings(addrs)
	return addrs, false, nil
}

// GatewayAddresses are the public addresses of this gateway as DNS knows
// them: the administration and main domains point here by construction. No
// outside service is asked.
func (service Service) GatewayAddresses() []string {
	cv, err := haproxy.LoadYAML(service.ConfigYAML)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, key := range []string{"admin_domain", "aut_domain", "root_domain"} {
		name := pycompat.OrStr(cv.Value(key))
		if name == "" {
			continue
		}
		addrs, _, err := service.lookupSorted(name)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (service Service) CertificateSource() string {
	cv, err := haproxy.LoadYAML(service.ConfigYAML)
	if err != nil {
		return "letsencrypt"
	}
	sd, _ := pycompat.AsMap(cv.Value("site_defaults"))
	if sd != nil {
		if src := pycompat.OrStr(sd.Value("certificate_source")); sites.ValidCertificateSource(src) {
			return src
		}
	}
	if src := pycompat.OrStr(cv.Value("easy_ha_proxy_certificate_source")); sites.ValidCertificateSource(src) {
		return src
	}
	return "letsencrypt"
}

// DNSCheck says whether a domain already points at this gateway. Only
// Let's Encrypt needs that before a certificate can be issued; an internal
// certificate is issued either way.
func (service Service) DNSCheck(domain string) api.SimpleDNSCheck {
	gateway := service.GatewayAddresses()
	needs := service.CertificateSource() == "letsencrypt"
	addrs, missing, err := service.lookupSorted(domain)
	status := "unknown"
	switch {
	case missing || (err == nil && len(addrs) == 0):
		status = "missing"
	case err != nil:
		status = "unknown"
	case len(gateway) == 0:
		status = "unknown"
	default:
		status = "elsewhere"
		set := map[string]bool{}
		for _, g := range gateway {
			set[g] = true
		}
		for _, a := range addrs {
			if set[a] {
				status = "ok"
				break
			}
		}
	}
	suggested := ""
	for _, g := range gateway {
		if a, err := netip.ParseAddr(g); err == nil && a.Is4() {
			suggested = g
			break
		}
	}
	if suggested == "" && len(gateway) > 0 {
		suggested = gateway[0]
	}
	if addrs == nil {
		addrs = []string{}
	}
	if gateway == nil {
		gateway = []string{}
	}
	return api.SimpleDNSCheck{
		OK: true, Domain: domain, Status: status, Addresses: addrs,
		GatewayAddresses: gateway, SuggestedAddress: suggested, DNSRequired: needs,
	}
}

var excludedProbePrefixes = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

func probeAddressAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range excludedProbePrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	if ip.Is4() {
		first := ip.As4()[0]
		return first > 0 && first < 240
	}
	return true
}

// BackendProbe connects to a site's server and finds out whether it
// speaks HTTPS, and whether its certificate is one HAProxy can verify.
func (service Service) BackendProbe(host string, port int64) api.SimpleBackendProbe {
	out := api.SimpleBackendProbe{OK: true, Host: host, Port: port, Checked: true}
	host = strings.Trim(host, "[]")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, literalErr := netip.ParseAddr(host)
	candidates := []string{host}
	if literalErr != nil {
		lookup := service.LookupHost
		if lookup == nil {
			lookup = net.DefaultResolver.LookupHost
		}
		var err error
		candidates, err = lookup(ctx, host)
		if err != nil {
			out.Error = err.Error()
			return out
		}
	}
	dial := service.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var conn net.Conn
	var err error
	for _, candidate := range candidates {
		ip, _ := netip.ParseAddr(candidate)
		if !probeAddressAllowed(ip) {
			continue
		}
		ip = ip.Unmap()
		out.Private = ip.IsPrivate() || ip.IsLinkLocalUnicast()
		conn, err = dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.FormatInt(port, 10)))
		if err == nil {
			break
		}
	}
	if conn == nil && err == nil {
		out.Checked = false
		return out
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Reachable = true
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- only to read the certificate
	if literalErr != nil {
		cfg.ServerName = host
	}
	client := tls.Client(conn, cfg)
	err = client.Handshake()
	defer client.Close()
	if err != nil {
		return out
	}
	out.TLS = true
	state := client.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		pool := x509.NewCertPool()
		for _, ca := range state.PeerCertificates[1:] {
			pool.AddCert(ca)
		}
		_, verr := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool})
		out.Trusted = verr == nil
	}
	return out
}
