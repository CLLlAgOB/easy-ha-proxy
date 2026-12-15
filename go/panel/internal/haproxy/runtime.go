package haproxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"easy-ha-proxy/panel/shared/pyyaml"
)

// HAProxyRuntimeCommand is haproxy_runtime_command.
func HAProxyRuntimeCommand(command, socketPath string, timeout time.Duration) (string, error) {
	if strings.ContainsAny(command, "\n\r\x00") {
		return "", &validation.ValueError{Msg: "invalid HAProxy runtime command"}
	}
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return "", &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(command + "\n")); err != nil {
		return "", &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	var buf bytes.Buffer
	chunk := make([]byte, 65536)
	// The time limit is for silence, not for the whole answer: a long table
	// that keeps coming is read to its end (up to four times the limit),
	// while an answer that stops part-way is an error.
	limit := time.Now().Add(4 * timeout)
	for {
		n, err := conn.Read(chunk)
		if n > 0 {
			next := time.Now().Add(timeout)
			if next.After(limit) {
				next = limit
			}
			_ = conn.SetReadDeadline(next)
		}
		buf.Write(chunk[:n])
		if buf.Len() > 16*1024*1024 {
			return "", &validation.ValueError{Msg: "HAProxy runtime response is too large"}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// A timeout or a reset is not the end of the answer: a cut
			// table read as whole showed a banned address as not banned.
			return "", &daemon.OSError{Msg: "HAProxy runtime answer incomplete: " + daemon.FormatOSError(err)}
		}
	}
	return strings.ToValidUTF8(buf.String(), "�"), nil
}

// validation.ValueError and daemon.OSError mirror the Python exception classes callers catch.
var tableMetaRe = regexp.MustCompile(`table:\s+(\w+).*type:\s+(\w+).*size:(\d+).*used:(\d+)`)

// ParseTableOutput is parse_table_output.
func ParseTableOutput(output string) *pyyaml.Map {
	lines := pycompat.SplitLines(output)
	if len(lines) == 0 {
		return nil
	}
	meta := pyyaml.NewMap()
	if m := tableMetaRe.FindStringSubmatch(lines[0]); m != nil {
		size, _ := strconv.ParseInt(m[3], 10, 64)
		used, _ := strconv.ParseInt(m[4], 10, 64)
		meta.Set("name", m[1])
		meta.Set("type", m[2])
		meta.Set("size", size)
		meta.Set("used", used)
	}
	var rows [][]string
	for _, ln := range lines[1:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.Fields(ln)
		data := pyyaml.NewMap()
		for _, p := range parts[1:] {
			if k, v, ok := strings.Cut(p, "="); ok {
				data.Set(k, v)
			}
		}
		ip, _ := data.Value("key").(string)
		expRaw := "0"
		if v, ok := data.Get("exp"); ok {
			expRaw = v.(string)
		}
		expSec := expRaw
		if n, err := strconv.ParseInt(strings.TrimSpace(expRaw), 10, 64); err == nil {
			expSec = strconv.FormatInt(int64(float64(n)/1000), 10)
		}
		if g, ok := data.Get("gpc0"); ok {
			blocked := false
			if n, err := strconv.ParseInt(strings.TrimSpace(g.(string)), 10, 64); err == nil {
				blocked = n > 0
			}
			code, _ := data.Value("gpt0").(string)
			status := "Not blocked"
			if blocked {
				status = "Blocked"
			}
			rows = append(rows, []string{ip, status, code, expSec})
			continue
		}
		for _, k := range data.Keys() {
			if strings.Contains(k.(string), "http_err_rate") {
				rows = append(rows, []string{ip, data.Value(k).(string), expSec})
				break
			}
		}
	}
	name, _ := meta.Value("name").(string)
	if strings.HasPrefix(name, "tbl_err") {
		key := func(r []string) int64 {
			if validation.IsDigits(r[1]) {
				n, _ := strconv.ParseInt(r[1], 10, 64)
				return n
			}
			return 0
		}
		sort.SliceStable(rows, func(i, j int) bool { return key(rows[i]) > key(rows[j]) })
		if len(rows) > 10 {
			rows = rows[:10]
		}
	}
	var headers []any
	switch {
	case strings.HasPrefix(name, "tbl_ban"):
		headers = []any{"IP Address", "Status", "Reason", "Expires"}
	case strings.HasPrefix(name, "tbl_err"):
		headers = []any{"IP Address", "Error Count", "Expires"}
	default:
		headers = []any{"IP Address", "Value", "Expires"}
	}
	rowList := make([]any, len(rows))
	for i, r := range rows {
		cells := make([]any, len(r))
		for j, c := range r {
			cells[j] = c
		}
		rowList[i] = cells
	}
	out := pyyaml.NewMap()
	out.Set("headers", headers)
	out.Set("rows", rowList)
	out.Set("meta", meta)
	return out
}

// pySplitlines is str.splitlines() for the line breaks that occur in text.
var timeRx = regexp.MustCompile(`^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$`)

func ageToSec(txt string) int64 {
	m := timeRx.FindStringSubmatch(txt)
	if m == nil {
		return 0
	}
	var total int64
	for i, mult := range []int64{3600, 60, 1} {
		if m[i+1] != "" {
			n, _ := strconv.ParseInt(m[i+1], 10, 64)
			total += n * mult
		}
	}
	return total
}

// ParseSessions is parse_sessions.
func ParseSessions(output string) []any {
	now := float64(time.Now().UnixNano()) / 1e9
	var conns []*pyyaml.Map
	for _, raw := range pycompat.SplitLines(output) {
		raw = strings.TrimSpace(raw)
		parts := strings.Fields(raw)
		if len(parts) == 0 {
			continue
		}
		c := pyyaml.NewMap()
		c.Set("id", strings.TrimRight(parts[0], ":"))
		c.Set("src_ip", nil)
		c.Set("src_port", nil)
		c.Set("fe", nil)
		c.Set("be", nil)
		c.Set("srv", nil)
		c.Set("duration", int64(0))
		c.Set("age_raw", nil)
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(p, "=")
			if !ok {
				continue
			}
			switch {
			case k == "src":
				if i := strings.LastIndex(v, ":"); i >= 0 {
					c.Set("src_ip", v[:i])
					c.Set("src_port", v[i+1:])
				} else {
					c.Set("src_ip", v)
					c.Set("src_port", nil)
				}
			case k == "fe" || k == "be" || k == "srv":
				c.Set(k, v)
			case k == "age_ms" && validation.IsDigits(v):
				n, _ := strconv.ParseInt(v, 10, 64)
				c.Set("duration", n/1000)
				c.Set("age_raw", v)
			case k == "age":
				c.Set("age_raw", v)
				if validation.IsDigits(v) {
					n, _ := strconv.ParseInt(v, 10, 64)
					c.Set("duration", n)
				} else {
					c.Set("duration", ageToSec(v))
				}
			case k == "ctime" && validation.IsDigits(v):
				n, _ := strconv.ParseInt(v, 10, 64)
				c.Set("duration", int64(now-float64(n)))
			}
		}
		if s, _ := c.Value("src_ip").(string); s != "" {
			conns = append(conns, c)
		}
	}
	sort.SliceStable(conns, func(i, j int) bool {
		return conns[i].Value("duration").(int64) > conns[j].Value("duration").(int64)
	})
	out := make([]any, len(conns))
	for i, c := range conns {
		out[i] = c
	}
	return out
}

// ControldRequest is _controld_request: one command line, the raw answer.
func ControldRequest(socketPath, cmd string, timeout time.Duration) string {
	if socketPath == "" {
		return "ERROR control socket is empty"
	}
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return "ERROR controld request failed: " + daemon.FormatOSError(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(strings.TrimSpace(cmd) + "\n")); err != nil {
		return "ERROR controld request failed: " + daemon.FormatOSError(err)
	}
	raw, err := ReadControldReply(conn)
	if err != nil {
		return "ERROR controld request failed: " + daemon.FormatOSError(err)
	}
	return strings.Trim(strings.ToValidUTF8(string(raw), "�"), "\n")
}
