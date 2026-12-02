package app

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"encoding/json"

	"easy-ha-proxy/panel/shared/pyyaml"
)

// dtoValue keeps the panel's ordered JSON, localization and Flask-compatible
// escaping when a response or a daemon command originates in a typed struct.
func dtoValue(payload any) (any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return pyyaml.JSONLoads(raw)
}

func (c *Ctx) apiJSON(status int, payload any) error {
	value, err := dtoValue(payload)
	if err != nil {
		return err
	}
	return c.JSON(status, value)
}

func apiObject(payload any) (*pycompat.Map, error) { return asObject(dtoValue(payload)) }

func decodeDTO[T any](payload any) (T, error) {
	var result T
	raw, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	return result, json.Unmarshal(raw, &result)
}
