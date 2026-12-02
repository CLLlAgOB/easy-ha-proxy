package app

import (
	"easy-ha-proxy/panel/internal/haproxy"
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

func (deps *Deps) haproxyService() *haproxy.Service {
	return &haproxy.Service{
		Paths: deps.Paths, ControlSocket: deps.haproxyControlSocket,
		ControlTimeout: deps.haproxyControlTimeout, GuardedTimeout: deps.haproxyGuardedTimeout,
		ConfirmTimeout: deps.haproxyConfirmTimeout, TemplateCache: &deps.configTemplates,
		MarkBackendSets: deps.markBackendSets, FollowBackendSets: deps.followBackendSets,
	}
}

func (deps *Deps) ConfigTransactionIsPending(op *Op) (bool, string) {
	return deps.haproxyService().ConfigTransactionIsPending(op)
}

func (deps *Deps) NewOp() *Op { return deps.haproxyService().NewOp() }
