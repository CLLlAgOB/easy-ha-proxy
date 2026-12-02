package app

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
)

type ValueError = validation.ValueError

func (deps *Deps) SiteIdentityConflict(candidate *pycompat.Map, others []any) string {
	return validation.SiteIdentityConflict(candidate, others, deps.signInPortalConflict)
}

var dnsProfileRe = validation.DnsProfileRe

var caIDRe = validation.CaIDRe

var intervalRe = validation.IntervalRe

var controlRe = validation.ControlRe
