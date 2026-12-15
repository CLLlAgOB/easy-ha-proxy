package app

import (
	"easy-ha-proxy/panel/internal/daemon"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
	"net/netip"
)

func envStrip(name, def string) string {
	v, ok := os.LookupEnv(name)
	if !ok {
		v = def
	}
	return strings.TrimSpace(v)
}

func envInt(name string, def int) int {
	if v, ok := os.LookupEnv(name); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func (deps *Deps) ControldRequest(cmd string, timeout time.Duration) string {
	return haproxy.ControldRequest(deps.ControlSocket, cmd, timeout)
}

// ReloadHAProxy is reload_haproxy.
func (deps *Deps) ReloadHAProxy() string {
	const masterSock = "/run/haproxy/master.sock"
	var attempts []string
	if deps.ControlSocket != "" {
		if _, err := os.Stat(deps.ControlSocket); err == nil {
			resp := strings.TrimSpace(deps.ControldRequest("reload", 15*time.Second))
			if strings.HasPrefix(resp, "OK") {
				detail := strings.TrimSpace(resp[2:])
				if detail == "" {
					detail = "ok"
				}
				return "controld reload ok: " + detail
			}
			msg := resp
			if msg == "" {
				msg = "empty response"
			}
			attempts = append(attempts, "controld reload failed: "+msg)
			log.Printf("reload_haproxy via controld failed: %s", msg)
		}
	}
	if _, err := os.Stat(masterSock); err == nil {
		// The master answers once the new worker is up: a slow start must not
		// read as a failed reload.
		out, err := haproxy.HAProxyRuntimeCommand("reload", masterSock, 30*time.Second)
		if err == nil {
			out = strings.TrimSpace(out)
			if out != "" && strings.Contains(out, "Error") {
				return "master reload error: " + out
			}
			return "master reload ok"
		}
		attempts = append(attempts, "master reload failed: "+err.Error())
	}
	if len(attempts) > 0 {
		return strings.Join(attempts, "; ")
	}
	return "reload skipped"
}

// ReadLogFile is read_log_file.
func (deps *Deps) ReadLogFile() (string, string, int) {
	raw, err := os.ReadFile(deps.LogFile)
	if err != nil {
		return "Error reading logs: " + pyFileError(err, deps.LogFile), "error", 0
	}
	text := strings.ToValidUTF8(string(raw), "�")
	return text, "file", len(pycompat.SplitLines(text))
}

// pyFileError is str(OSError) for a failed open: "[Errno 2] No such file or directory: '/x'".
func pyFileError(err error, path string) string {
	return pyOSError(err) + ": '" + path + "'"
}

// GrepLastLogsForIP is grep_last_logs_for_ip.
func (deps *Deps) GrepLastLogsForIP(ip string, limit int) []string {
	if _, err := netip.ParseAddr(ip); err != nil || strings.Contains(ip, "%") {
		return []string{"[ERROR] invalid ip: " + ip}
	}
	resp := deps.ControldRequest(fmt.Sprintf("logs-ip %s %d", ip, limit), 10*time.Second)
	if resp == "" {
		return []string{"[ERROR] empty response from controld"}
	}
	if strings.HasPrefix(resp, "ERROR") {
		return []string{resp}
	}
	if !strings.HasPrefix(resp, "OK") {
		return []string{"[ERROR] unexpected response: " + pycompat.TruncateRunes(resp, 200)}
	}
	_, payload, found := strings.Cut(resp, " ")
	if !found {
		return []string{}
	}
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return []string{}
	}
	raw, err := haproxy.PyB64Decode(payload)
	if err != nil {
		return []string{"[ERROR] cannot decode logs payload: " + err.Error()}
	}
	var out []string
	for _, ln := range pycompat.SplitLines(strings.ToValidUTF8(string(raw), "�")) {
		if strings.TrimSpace(ln) != "" {
			out = append(out, ln)
		}
	}
	return out
}

// pyB64Decode is base64.b64decode(validate=False): non-alphabet bytes are dropped.

// ControldGetAttackers is controld_get_attackers.
func (deps *Deps) ControldGetAttackers(timeout time.Duration) *pyyaml.Map {
	diag := func() *pyyaml.Map {
		d := pyyaml.NewMap()
		d.Set("source", "controld")
		return d
	}
	fail := func(msg string) *pyyaml.Map {
		m := pyyaml.NewMap()
		m.Set("error", msg)
		m.Set("diagnostic", diag())
		return m
	}
	resp := deps.ControldRequest("logs-attackers", timeout)
	if resp == "" {
		return fail("empty response from controld")
	}
	if strings.HasPrefix(resp, "ERROR") {
		return fail(resp)
	}
	if !strings.HasPrefix(resp, "OK") {
		return fail("unexpected response: " + pycompat.TruncateRunes(resp, 200))
	}
	payload := ""
	if _, rest, ok := strings.Cut(resp, " "); ok {
		payload = strings.TrimSpace(rest)
	}
	if payload == "" {
		m := pyyaml.NewMap()
		m.Set("code_400", []any{})
		m.Set("code_451", []any{})
		d := diag()
		d.Set("empty", true)
		m.Set("diagnostic", d)
		return m
	}
	if raw, err := haproxy.PyB64Decode(payload); err == nil {
		if v, err := pyyaml.JSONLoads([]byte(strings.ToValidUTF8(string(raw), "�"))); err == nil {
			if m, ok := v.(*pyyaml.Map); ok {
				return m
			}
			return fail("controld payload is not a JSON object")
		}
	}
	v, err := pyyaml.JSONLoads([]byte(payload))
	if err != nil {
		return fail("cannot parse controld payload as json: " + err.Error())
	}
	if m, ok := v.(*pyyaml.Map); ok {
		return m
	}
	return fail("controld payload is not a JSON object")
}

func pick(list []string, value string, def string) string {
	for _, v := range list {
		if v == value {
			return v
		}
	}
	return def
}

func isUnavailable(err error) bool { return daemon.IsUnavailable(err) }
