package backendsets

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"easy-ha-proxy/panel/shared/jinja"
)

const (
	Key         = "backend_presets"
	PresetField = "servers_preset"
	PortField   = "servers_preset_port"
	IDField     = "servers_preset_id"
	noteMax     = 64
	MaxServers  = 16
)

var presetIDRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// presetNameOK is NAME_RE = ^[^\W_][\w .-]{0,47}$ with Unicode \w.
func presetNameOK(name string) bool {
	rs := []rune(name)
	if len(rs) == 0 || len(rs) > 48 {
		return false
	}
	isWord := func(r rune) bool {
		return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Nd, r)
	}
	if !isWord(rs[0]) || rs[0] == '_' {
		return false
	}
	for _, r := range rs[1:] {
		if !(isWord(r) || r == ' ' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func FromVars(varsData any) []*pycompat.Map {
	raw, ok := pycompat.AsList(pycompat.Get(varsData, Key))
	if !ok {
		return nil
	}
	var out []*pycompat.Map
	for _, it := range raw {
		if m, ok := pycompat.AsMap(it); ok && jinja.Truthy(m.Value("name")) {
			out = append(out, m)
		}
	}
	return out
}

func Find(presets []*pycompat.Map, name any) *pycompat.Map {
	wanted := pycompat.OrStr(name)
	for _, p := range presets {
		if jinja.Str(p.Value("name")) == wanted {
			return p
		}
	}
	return nil
}

func EffectiveID(p *pycompat.Map) string {
	stored := pycompat.StrOrEmpty(p.Value("id"))
	if presetIDRe.MatchString(stored) {
		return stored
	}
	sum := sha256.Sum256([]byte("backend-set:" + jinja.Str(p.Value("name"))))
	return hex.EncodeToString(sum[:])[:12]
}

func FindByID(presets []*pycompat.Map, id any) *pycompat.Map {
	wanted := pycompat.OrStr(id)
	if !presetIDRe.MatchString(wanted) {
		return nil
	}
	for _, p := range presets {
		if EffectiveID(p) == wanted {
			return p
		}
	}
	return nil
}

func TokenHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Normalize is normalize_preset.
func Normalize(raw any) (*pycompat.Map, error) {
	m, ok := pycompat.AsMap(raw)
	if !ok {
		return nil, &validation.ValueError{Msg: "Invalid backend set (expected an object)"}
	}
	name := pycompat.OrStr(m.Value("name"))
	if !presetNameOK(name) {
		return nil, &validation.ValueError{Msg: "Backend set name: up to 48 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit"}
	}
	in, ok := pycompat.AsList(m.Value("servers"))
	if !ok {
		return nil, &validation.ValueError{Msg: "A backend set needs a list of addresses"}
	}
	var servers []any
	seen := map[string]bool{}
	for i, it := range in {
		index := i + 1
		item, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		hostText := pycompat.OrStr(item.Value("host"))
		if hostText == "" {
			continue
		}
		host, err := validation.ValidateHost(hostText, fmt.Sprintf("address %d", index))
		if err != nil {
			return nil, err
		}
		if seen[strings.ToLower(host)] {
			return nil, validation.ValueErr("Address %s appears twice in the set", host)
		}
		seen[strings.ToLower(host)] = true
		role := strings.ToLower(pycompat.OrStr(pycompat.OrValue(item.Value("role"), "primary")))
		if role != "primary" && role != "backup" {
			return nil, validation.ValueErr("Address %d: role must be primary or backup", index)
		}
		server := pycompat.NewMap("host", host, "role", role)
		w := item.Value("weight")
		if w != nil && w != "" {
			n, err := pycompat.Int(w)
			if err != nil || n < 1 || n > 256 {
				return nil, validation.ValueErr("Address %d: weight must be a number from 1 to 256", index)
			}
			server.Set("weight", n)
		}
		note := pycompat.TruncateRunes(strings.Join(strings.Fields(pycompat.StrOrEmpty(item.Value("note"))), " "), noteMax)
		if note != "" {
			server.Set("note", note)
		}
		servers = append(servers, server)
	}
	if len(servers) == 0 {
		return nil, &validation.ValueError{Msg: "A backend set needs at least one address"}
	}
	if len(servers) > MaxServers {
		return nil, validation.ValueErr("A backend set holds at most %d addresses", MaxServers)
	}
	hasPrimary := false
	for _, s := range servers {
		if s.(*pycompat.Map).Value("role") == "primary" {
			hasPrimary = true
		}
	}
	if !hasPrimary {
		return nil, &validation.ValueError{Msg: "A backend set needs at least one primary address"}
	}
	return pycompat.NewMap("name", name, "servers", servers), nil
}

func expandServers(preset *pycompat.Map, port int64, weights bool) []any {
	var out []any
	primary, backup := 0, 0
	list, _ := pycompat.AsList(pycompat.OrValue(preset.Value("servers"), []any{}))
	for _, s := range list {
		server := s.(*pycompat.Map)
		isBackup := server.Value("role") == "backup"
		var name string
		if isBackup {
			backup++
			name = fmt.Sprintf("backup%d", backup)
		} else {
			primary++
			name = fmt.Sprintf("srv%d", primary)
		}
		entry := pycompat.NewMap("name", name, "host", server.Value("host"), "port", port)
		if isBackup {
			entry.Set("backup", true)
		}
		if weights && jinja.Truthy(server.Value("weight")) {
			entry.Set("weight", server.Value("weight"))
		}
		out = append(out, entry)
	}
	if out == nil {
		out = []any{}
	}
	return out
}

func Reference(entry *pycompat.Map, presets []*pycompat.Map) (*pycompat.Map, error) {
	name := pycompat.OrStr(entry.Value(PresetField))
	if name == "" {
		for _, f := range []string{PresetField, PortField, IDField} {
			entry.Delete(f)
		}
		return nil, nil
	}
	p := Find(presets, name)
	if p == nil {
		p = FindByID(presets, entry.Value(IDField))
	}
	if p == nil {
		return nil, validation.ValueErr("Backend set %s does not exist", pycompat.Repr(name))
	}
	entry.Set(PresetField, p.Value("name"))
	return p, nil
}

// ApplyToSite is apply_to_site.
func ApplyToSite(entry *pycompat.Map, presets []*pycompat.Map) error {
	p, err := Reference(entry, presets)
	if err != nil || p == nil {
		return err
	}
	p, err = Normalize(p)
	if err != nil {
		return err
	}
	port, err := validation.ValidatePort(entry.Value(PortField), "backend set port")
	if err != nil {
		return err
	}
	entry.Set(PortField, port)
	entry.Set("servers", expandServers(p, port, true))
	entry.Delete("backend_ip")
	entry.Delete("backend_port")
	return nil
}

// ApplyToTCP is apply_to_tcp.
func ApplyToTCP(entry *pycompat.Map, presets []*pycompat.Map) error {
	p, err := Reference(entry, presets)
	if err != nil || p == nil {
		return err
	}
	port, err := validation.ValidatePort(entry.Value(PortField), "backend set port")
	if err != nil {
		return err
	}
	entry.Set(PortField, port)
	entry.Set("servers", expandServers(p, port, false))
	entry.Delete("backend_host")
	entry.Delete("backend_port")
	return nil
}

// ApplyToUDP is apply_to_udp.
func ApplyToUDP(entry *pycompat.Map, presets []*pycompat.Map) error {
	p, err := Reference(entry, presets)
	entry.Delete(PortField)
	if err != nil || p == nil {
		return err
	}
	entry.Set(IDField, EffectiveID(p))
	list, _ := pycompat.AsList(pycompat.OrValue(p.Value("servers"), []any{}))
	primary, backup := "", ""
	for _, s := range list {
		sm := s.(*pycompat.Map)
		if sm.Value("role") != "backup" && primary == "" {
			primary = jinja.Str(sm.Value("host"))
		}
		if sm.Value("role") == "backup" && backup == "" {
			backup = jinja.Str(sm.Value("host"))
		}
	}
	entry.Set("backend_host", primary)
	if backup != "" {
		entry.Set("backup_host", backup)
	} else {
		for _, f := range []string{"backup_host", "backup_port", "health_check", "health_port"} {
			entry.Delete(f)
		}
	}
	return nil
}
