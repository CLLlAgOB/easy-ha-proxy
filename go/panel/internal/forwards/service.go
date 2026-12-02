package forwards

import (
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/trash"
	"easy-ha-proxy/panel/shared/pyyaml"
)

type Service struct {
	Proxy *haproxy.Service
	Trash trash.Store
}

func (service Service) keep(op *haproxy.Op, kind, name string, entry any, extra *pycompat.Map) (string, error) {
	var actor string
	if op != nil {
		actor = op.Actor
	}
	return service.Trash.TrashKeep(actor, kind, name, entry, extra)
}

func (service Service) loadPresets() ([]*pycompat.Map, error) {
	data, err := haproxy.LoadYAML(service.Proxy.ConfigYAML)
	if err != nil {
		return nil, err
	}
	return backendsets.FromVars(data), nil
}

func dumpYAML(data any) (string, error) {
	return pyyaml.Dump(data, pyyaml.Options{AllowUnicode: true})
}
