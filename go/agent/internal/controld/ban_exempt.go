package controld

import (
	"bufio"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/ipsets"
)

// What HAProxy never refuses for a ban -- `!ip_whitelist` on every tbl_ban
// check, and `!allowed_admin` with admin IPs on -- has to pass the firewall
// too: HP_BAN dropped a banned address that had been put on the allow list
// until its ban ran out (up to 90 days), with nothing in HAProxy's log to
// show why. The exempt set mirrors those lists; HP_BAN skips its members.

// ipsetRun is the ipsets.Runner over controld's own command runner.
func ipsetRun(argv ...string) (string, error) {
	res, err := runCmd(argv, nil, ipsetTimeout*time.Second)
	return res.stdout, err
}

// allowListEntries reads the IPv4 addresses and networks of allow-list files
// (one per line, "#" starts a comment), as ipset writes them: a single
// address without "/32". A missing or unreadable file adds nothing.
func allowListEntries(paths ...string) map[string]bool {
	out := map[string]bool{}
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			for _, word := range strings.Fields(line) {
				if entry, ok := ipv4Entry(word); ok {
					out[entry] = true
				}
			}
		}
		_ = f.Close()
	}
	return out
}

// ipv4Entry is word as an ipset hash:net member, or false for anything else
// (IPv6 never reaches the IPv4 ban path).
func ipv4Entry(word string) (string, bool) {
	if strings.Contains(word, "/") {
		p, err := netip.ParsePrefix(word)
		if err != nil || !p.Addr().Is4() {
			return "", false
		}
		p = p.Masked()
		if p.Bits() == 32 {
			return p.Addr().String(), true
		}
		if p.Bits() == 0 {
			return "", false // the whole Internet would switch bans off
		}
		return p.String(), true
	}
	a, err := netip.ParseAddr(word)
	if err != nil || !a.Is4() {
		return "", false
	}
	return a.String(), true
}

// adminListExempt reports whether the configuration HAProxy runs lets the
// admin list past a ban: "# guardd-ban-exempt allow-list admin-list" (admin
// IPs on). Without the marker (an older template) only the allow list does.
func (d *Daemon) adminListExempt() bool {
	fi, err := os.Stat(d.Opts.HAProxyCfgPath)
	if err != nil {
		return false
	}
	sig := fmt.Sprintf("%d:%d", fi.ModTime().UnixNano(), fi.Size())
	if sig == d.exemptCfgSig {
		return d.exemptAdmin
	}
	raw, err := os.ReadFile(d.Opts.HAProxyCfgPath)
	if err != nil {
		return false
	}
	d.exemptCfgSig, d.exemptAdmin = sig, markerListsAdmin(string(raw))
	return d.exemptAdmin
}

// markerListsAdmin finds "admin-list" on the guardd-ban-exempt marker line.
func markerListsAdmin(cfg string) bool {
	for _, line := range strings.Split(cfg, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 || fields[0] != "guardd-ban-exempt" {
			continue
		}
		for _, f := range fields[1:] {
			if f == "admin-list" {
				return true
			}
		}
		return false
	}
	return false
}

func (d *Daemon) syncExemptOnce() error {
	lists := []string{d.Opts.WhitelistGlobalPath}
	if d.adminListExempt() {
		lists = append(lists, d.Opts.AdminAllowlistPath)
	}
	wanted := allowListEntries(lists...)
	unlock, err := ipsets.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	have := d.ipsetMembers(d.Opts.ExemptIpset)
	toAdd, toDel := minus(wanted, have), minus(have, wanted)
	if len(toAdd) == 0 && len(toDel) == 0 {
		return nil
	}
	lines := []string{}
	for _, e := range sortedKeys(toDel) {
		lines = append(lines, "del "+d.Opts.ExemptIpset+" "+e)
	}
	for _, e := range sortedKeys(toAdd) {
		lines = append(lines, "add "+d.Opts.ExemptIpset+" "+e)
	}
	if _, err := runCmd([]string{"ipset", "-exist", "restore"}, strPtr(strings.Join(lines, "\n")+"\n"), ipsetTimeout*time.Second); err != nil {
		log.Printf("Failed to update ipset %s (+%d, -%d): %s", d.Opts.ExemptIpset, len(toAdd), len(toDel), pyErr(err))
		return nil
	}
	log.Printf("Ban exemptions (allow lists): +%d, -%d", len(toAdd), len(toDel))
	return nil
}

// banSets are the sets the ban firewall rules name, with the room each needs.
func (d *Daemon) banSets() []ipsets.Spec {
	return []ipsets.Spec{
		{Name: d.Opts.IpsetName, Type: "hash:ip", MaxElem: ipsets.BanMaxElem},
		{Name: d.Opts.PageIpset, Type: "hash:ip", MaxElem: ipsets.BanMaxElem},
		{Name: d.Opts.ExemptIpset, Type: "hash:net"},
	}
}
