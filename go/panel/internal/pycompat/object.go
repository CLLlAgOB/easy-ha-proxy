package pycompat

import (
	"easy-ha-proxy/panel/shared/jinja"
	"fmt"
)

// ListEntries is (payload.get(key) or []) iterated as entries.
func ListEntries(m *Map, key string) []any {
	l, _ := AsList(OrValue(m.Value(key), []any{}))
	return l
}

// IntOrZero is int(value or 0); a value int() refuses is the 500 it was.
func IntOrZero(v any) (int64, error) {
	if !jinja.Truthy(v) {
		return 0, nil
	}
	return Int(v)
}

// MissingAttribute is the AttributeError a view hits calling a dict method on a non-dict.
func MissingAttribute(v any, attr string) error {
	return fmt.Errorf("'%s' object has no attribute '%s'", TypeName(v), attr)
}

func IntOrDefaultZero(v any) int64 {
	n, _ := Int(v)
	return n
}
