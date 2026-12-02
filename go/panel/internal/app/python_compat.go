package app

import "easy-ha-proxy/panel/internal/pycompat"

type Map = pycompat.Map
type JSONOpts = pycompat.JSONOpts
type TypeError = pycompat.TypeError

func pyRepr(v any) string                         { return pycompat.Repr(v) }
func pyInt(v any) (int64, error)                  { return pycompat.Int(v) }
func parsePyIntString(s string) (int64, error)    { return pycompat.ParseInt(s) }
func asMap(v any) (*Map, bool)                    { return pycompat.AsMap(v) }
func asList(v any) ([]any, bool)                  { return pycompat.AsList(v) }
func get(v any, key string) any                   { return pycompat.Get(v, key) }
func has(v any, key string) bool                  { return pycompat.Has(v, key) }
func strip(v any) string                          { return pycompat.Strip(v) }
func orStr(v any) string                          { return pycompat.OrStr(v) }
func pyIsDigit(s string) bool                     { return pycompat.IsDigit(s) }
func pyLen(s string) int                          { return pycompat.Len(s) }
func copyMap(m *Map) *Map                         { return pycompat.CopyMap(m) }
func jinjaEqual(a, b any) bool                    { return pycompat.Equal(a, b) }
func pyDecodeReplace(b []byte) string             { return pycompat.DecodeReplace(b) }
func strOrEmpty(v any) string                     { return pycompat.StrOrEmpty(v) }
func pyTypeName(v any) string                     { return pycompat.TypeName(v) }
func PyJSON(v any, opts JSONOpts) (string, error) { return pycompat.PyJSON(v, opts) }
func MustJSON(v any, opts JSONOpts) string        { return pycompat.MustJSON(v, opts) }
func concurrently(fns ...func())                  { pycompat.Concurrently(fns...) }

func newMap(kv ...any) *Map             { return pycompat.NewMap(kv...) }
func orValue(values ...any) any         { return pycompat.OrValue(values...) }
func truncRunes(s string, n int) string { return pycompat.TruncateRunes(s, n) }

func strList(items ...string) []any { return pycompat.StrList(items...) }

func noneIfEmpty(s string) any { return pycompat.NoneIfEmpty(s) }

func pySplitlines(s string) []string { return pycompat.SplitLines(s) }
