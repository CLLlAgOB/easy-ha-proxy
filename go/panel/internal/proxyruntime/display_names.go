package proxyruntime

import (
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/pycompat"
)

// ---- display names (services._load_display_map_from_cfg) ----

type DisplayNames struct {
	Path    string
	mu      sync.Mutex
	mtime   time.Time
	mapping map[string]string
	loaded  bool
}

var (
	cfgBackendRe    = regexp.MustCompile(`^\s*backend\s+(\S+)`)
	cfgDisplayTagRe = regexp.MustCompile(`^\s*#\s*display-name:\s*(.+)\s*$`)
)

// cfgLines reads a text file the way Python's text mode iterates it:
// UTF-8 with errors="ignore" and universal newlines.
func cfgLines(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.ToValidUTF8(string(raw), "")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines, nil
}

func (names *DisplayNames) Load() map[string]string {
	path := names.Path
	var mtime time.Time
	if fi, err := os.Stat(path); err == nil {
		mtime = fi.ModTime()
	}
	names.mu.Lock()
	defer names.mu.Unlock()
	if names.loaded && mtime.Equal(names.mtime) {
		return names.mapping
	}
	mapping := map[string]string{}
	if lines, err := cfgLines(path); err == nil {
		current := ""
		for _, line := range lines {
			if m := cfgBackendRe.FindStringSubmatch(line); m != nil {
				current = pycompat.StripSpace(m[1])
				continue
			}
			if m := cfgDisplayTagRe.FindStringSubmatch(line); m != nil && current != "" {
				if _, taken := mapping[current]; !taken {
					mapping[current] = pycompat.StripSpace(m[1])
				}
			}
		}
	}
	names.mtime, names.mapping, names.loaded = mtime, mapping, true
	return mapping
}

// monitoringDisplayName is display_name: a backend's readable name.
func (names *DisplayNames) Label(proxy string) string {
	if tagged := names.Load()[proxy]; tagged != "" {
		return tagged
	}
	return strings.ReplaceAll(strings.TrimPrefix(proxy, "be_"), "_", ".")
}

var (
	cfgServerRe = regexp.MustCompile(`^\s+server\s+(?P<name>\S+)\s+(?P<host>[^\s:]+|\[[^\]]+\]):(?P<port>\d+)(?P<rest>.*)$`)
)

type BackendServer struct {
	Proxy, Server, Host string
	Backup              bool
}

func (names *DisplayNames) BackendServers() []BackendServer {
	path := names.Path
	lines, err := cfgLines(path)
	if err != nil {
		log.Printf("cannot read %s for uplinks: %s", path, daemon.FormatFileError(err, path))
		return nil
	}
	var found []BackendServer
	current := ""
	for _, line := range lines {
		if m := cfgBackendRe.FindStringSubmatch(line); m != nil {
			current = m[1]
			continue
		}
		if current == "" {
			continue
		}
		m := cfgServerRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		found = append(found, BackendServer{Proxy: current, Server: m[1], Host: strings.Trim(m[2], "[]"),
			Backup: strings.Contains(m[4], " backup")})
	}
	return found
}
