package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A client that keeps sending stays on the conntrack entry it has: when its
// port gets another backend it would go on to the old one, which the new
// rules no longer let through. So the entries of changed ports are deleted.

var udpDNATRuleRE = regexp.MustCompile(`--dport (\d+) .*--to-destination (\S+)`)

// udpTargets maps each listen port to the backend its DNAT rule names.
func udpTargets(rules []string) map[int]string {
	out := map[int]string{}
	for _, rule := range rules {
		if m := udpDNATRuleRE.FindStringSubmatch(rule); m != nil {
			port, _ := strconv.Atoi(m[1])
			out[port] = m[2]
		}
	}
	return out
}

func commandLines(commands [][]string) []string {
	out := make([]string, len(commands))
	for i, c := range commands {
		out[i] = strings.Join(c, " ")
	}
	return out
}

// changedPorts maps the listen ports whose backend differs to the address
// they had before ("" for a port that had none).
func changedPorts(before, after map[int]string) map[int]string {
	out := map[int]string{}
	for port, target := range before {
		if after[port] != target {
			host, _, _ := net.SplitHostPort(target)
			out[port] = host
		}
	}
	for port := range after {
		if _, had := before[port]; !had {
			out[port] = ""
		}
	}
	return out
}

type udpFlow struct {
	dst  string
	port int
}

// staleFlows picks from `conntrack -L` what still stands for the earlier
// rules: flows to this machine on a changed port, and flows an earlier rule
// sent to its backend. Other traffic that passes through on that port, such
// as a container's DNS queries, stays.
func staleFlows(listing string, changed map[int]string, local map[string]bool) []udpFlow {
	seen := map[udpFlow]bool{}
	for _, line := range strings.Split(listing, "\n") {
		var dst, reply string
		port := 0
		for _, field := range strings.Fields(line) {
			key, value, _ := strings.Cut(field, "=")
			switch {
			case key == "dst" && dst == "":
				dst = value
			case key == "dport" && port == 0:
				port, _ = strconv.Atoi(value)
			case key == "src" && dst != "":
				reply = value
			}
		}
		before, isChanged := changed[port]
		if isChanged && dst != "" && (local[dst] || (before != "" && reply == before)) {
			seen[udpFlow{dst, port}] = true
		}
	}
	out := make([]udpFlow, 0, len(seen))
	for flow := range seen {
		out = append(out, flow)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].port < out[j].port || out[i].port == out[j].port && out[i].dst < out[j].dst
	})
	return out
}

func localAddresses() map[string]bool {
	out := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			out[n.IP.String()] = true
		}
	}
	return out
}

// dropStaleFlows is best effort: the rules are installed already, and without
// it the clients move once their entry expires.
func dropStaleFlows(before, after map[int]string, logw io.Writer) {
	changed := changedPorts(before, after)
	if len(changed) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out, errb bytes.Buffer
	list := exec.CommandContext(ctx, "conntrack", "-L", "-p", "udp")
	list.Stdout, list.Stderr = &out, &errb
	if err := list.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			udpLog(logw, "conntrack is not installed: existing UDP flows move after their timeout")
		} else {
			udpLog(logw, fmt.Sprintf("existing UDP flows move after their timeout: conntrack failed: %v %s", err, strings.TrimSpace(errb.String())))
		}
		return
	}
	for _, flow := range staleFlows(out.String(), changed, localAddresses()) {
		// It fails when the entry expired meanwhile, which is just as well.
		_ = exec.CommandContext(ctx, "conntrack", "-D", "-p", "udp", "--orig-dst", flow.dst, "--orig-port-dst", strconv.Itoa(flow.port)).Run()
	}
}
