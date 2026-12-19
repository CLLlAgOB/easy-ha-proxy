package allowlist

import (
	"net/netip"
	"strings"
)

const Header = "# HAProxy global whitelist\n"

// Reply carries either the contents of the host file or the change applied to it.
type Reply struct {
	Text    string   `json:"text,omitempty"`
	Missing bool     `json:"missing,omitempty"`
	Added   bool     `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func MayAdd(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() >= 8
	}
	return prefix.Bits() >= 32
}

func Lines(text string) []string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// Toggle removes existing matches, or adds the CIDR when policy allows it.
func Toggle(lines []string, cidr string, addable bool) ([]string, Reply) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return lines, Reply{Error: "invalid network prefix"}
	}
	cidr = prefix.Masked().String()
	bare := cidr
	if prefix.Bits() == prefix.Addr().BitLen() {
		bare = prefix.Addr().String()
	}
	kept, removed := remove(lines, bare, cidr)
	if len(removed) != 0 {
		return kept, Reply{Removed: []string{cidr}}
	}
	if !addable {
		return lines, Reply{}
	}
	terminateLastLine(kept)
	return append(kept, cidr+"\n"), Reply{Added: true}
}

// RemoveHost removes both spellings of a single address. Networks are kept.
func RemoveHost(lines []string, addr netip.Addr) ([]string, Reply) {
	kept, removed := remove(lines, addr.String(), netip.PrefixFrom(addr, addr.BitLen()).String())
	terminateLastLine(kept)
	return kept, Reply{Removed: removed}
}

func terminateLastLine(lines []string) {
	if last := len(lines) - 1; last >= 0 && !strings.HasSuffix(lines[last], "\n") {
		lines[last] += "\n"
	}
}

func remove(lines []string, bare, prefix string) (kept, removed []string) {
	for _, line := range lines {
		value, _, _ := strings.Cut(line, "#")
		value = strings.TrimSpace(value)
		if value == bare || value == prefix {
			removed = append(removed, value)
			continue
		}
		kept = append(kept, line)
	}
	return kept, removed
}
