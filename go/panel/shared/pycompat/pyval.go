package pycompat

// Python value semantics the ported services lean on: int(), str(), repr(),
// isinstance checks on decoded YAML/JSON values.

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pyyaml"
)

// Map is a Python dict.
type Map = pyyaml.Map

func Repr(v any) string { return jinja.Repr(v) }

var errNotInt = errors.New("invalid literal for int()")

// Int is int(v): bools are 0/1, floats truncate, strings parse in base 10
// with surrounding whitespace, a sign and digit-separating underscores.
func Int(v any) (int64, error) {
	switch x := v.(type) {
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case float64:
		if math.IsInf(x, 0) || math.IsNaN(x) {
			return 0, errNotInt
		}
		return int64(x), nil
	case string:
		return ParseInt(x)
	}
	return 0, errNotInt
}

func ParseInt(s string) (int64, error) {
	t := strings.TrimFunc(s, unicode.IsSpace)
	if t == "" {
		return 0, errNotInt
	}
	sign := ""
	if t[0] == '+' || t[0] == '-' {
		if t[0] == '-' {
			sign = "-"
		}
		t = t[1:]
	}
	if t == "" || t[0] == '_' || t[len(t)-1] == '_' || strings.Contains(t, "__") {
		return 0, errNotInt
	}
	var b strings.Builder
	for _, r := range t {
		switch {
		case r == '_':
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case unicode.IsDigit(r):
			b.WriteRune('0' + rune(digitValue(r)))
		default:
			return 0, errNotInt
		}
	}
	n, err := strconv.ParseInt(sign+b.String(), 10, 64)
	if err != nil {
		return 0, errNotInt
	}
	return n, nil
}

func digitValue(r rune) int {
	for base := r; base >= r-9; base-- {
		if !unicode.IsDigit(base - 1) {
			return int(r - base)
		}
	}
	return 0
}

func AsMap(v any) (*Map, bool) {
	m, ok := v.(*Map)
	return m, ok && m != nil
}

func AsList(v any) ([]any, bool) {
	l, ok := v.([]any)
	return l, ok
}

// Get is d.get(key) on a dict-like value (nil when absent or not a dict).
func Get(v any, key string) any {
	if m, ok := AsMap(v); ok {
		return m.Value(key)
	}
	return nil
}

func Has(v any, key string) bool {
	if m, ok := AsMap(v); ok {
		_, found := m.Get(key)
		return found
	}
	return false
}

// Strip is str(v).strip().
func Strip(v any) string { return strings.TrimFunc(jinja.Str(v), unicode.IsSpace) }

// OrStr is str(v or "").strip().
func OrStr(v any) string { return strings.TrimFunc(StrOrEmpty(v), unicode.IsSpace) }

func IsDigit(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func Len(s string) int { return len([]rune(s)) }

func CopyMap(m *Map) *Map {
	out := pyyaml.NewMap()
	m.Each(func(k, v any) { out.Set(k, v) })
	return out
}

func Equal(a, b any) bool { return jinja.Equal(a, b) }

// DecodeReplace is bytes.decode("utf-8", errors="replace"): every maximal
// invalid subpart becomes one U+FFFD, as CPython does (strings.ToValidUTF8
// folds a whole run into one).
func DecodeReplace(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		n, lo, hi := 0, byte(0x80), byte(0xBF)
		switch {
		case c >= 0xC2 && c <= 0xDF:
			n = 2
		case c == 0xE0:
			n, lo = 3, 0xA0
		case c >= 0xE1 && c <= 0xEC, c == 0xEE, c == 0xEF:
			n = 3
		case c == 0xED:
			n, hi = 3, 0x9F
		case c == 0xF0:
			n, lo = 4, 0x90
		case c >= 0xF1 && c <= 0xF3:
			n = 4
		case c == 0xF4:
			n, hi = 4, 0x8F
		}
		if n == 0 {
			sb.WriteString("\uFFFD")
			i++
			continue
		}
		k := 1
		for ; k < n && i+k < len(b); k++ {
			x := b[i+k]
			if k == 1 && (x < lo || x > hi) || k > 1 && (x < 0x80 || x > 0xBF) {
				break
			}
		}
		if k < n {
			sb.WriteString("\uFFFD")
			i += k
			continue
		}
		sb.Write(b[i : i+n])
		i += n
	}
	return sb.String()
}

// StrOrEmpty is str(value or "").
func StrOrEmpty(v any) string {
	if !jinja.Truthy(v) {
		return ""
	}
	return jinja.Str(v)
}

// TypeError mirrors Python's TypeError.
type TypeError struct{ Msg string }

func (e *TypeError) Error() string { return e.Msg }

func TypeName(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case int64, int:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case []any:
		return "list"
	case *Map:
		return "dict"
	}
	return fmt.Sprintf("%T", v)
}
