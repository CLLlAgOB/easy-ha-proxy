package proxyruntime

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"

	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/allowlist"
)

func (service *Service) globalAllowlist(command string) (allowlist.Reply, bool, error) {
	if service.config.ControlSocket == "" {
		return allowlist.Reply{}, false, nil
	}
	if _, err := os.Stat(service.config.ControlSocket); errors.Is(err, os.ErrNotExist) {
		return allowlist.Reply{}, false, nil
	}
	reply := haproxy.ControldRequest(service.config.ControlSocket, "global-allowlist "+command, 15*time.Second)
	if reply == "ERROR unknown command" {
		return allowlist.Reply{}, false, nil
	}
	status, body, _ := strings.Cut(reply, " ")
	raw, err := haproxy.PyB64DecodeStrict(body)
	if err != nil {
		return allowlist.Reply{}, true, errors.New(reply)
	}
	var result allowlist.Reply
	if err := json.Unmarshal(raw, &result); err != nil {
		return result, true, err
	}
	if status != "OK" {
		return result, true, errors.New(result.Error)
	}
	return result, true, nil
}

// ReadGlobalWhitelist reads the current host file, even if an older panel
// container configuration still mounts a previous inode.
func (service *Service) ReadGlobalWhitelist() (string, error) {
	if result, supported, err := service.globalAllowlist("read"); supported {
		if err == nil && result.Missing {
			err = os.ErrNotExist
		}
		return result.Text, err
	}
	return ReadTextUniversal(service.config.WhitelistGlobalFile)
}

func (service *Service) toggleGlobalWhitelist(cidr string, addable bool) (bool, bool, error) {
	if result, supported, err := service.globalAllowlist("toggle " + cidr); supported {
		return len(result.Removed) != 0, result.Added, err
	}
	service.ensureWhitelistGlobalFile()
	return ToggleCIDRInFile(service.config.WhitelistGlobalFile, cidr, addable)
}

func (service *Service) removeGlobalWhitelistHost(addr netip.Addr) ([]string, error) {
	if result, supported, err := service.globalAllowlist("remove-host " + addr.String()); supported {
		return result.Removed, err
	}
	service.ensureWhitelistGlobalFile()
	var result allowlist.Reply
	err := rewriteLocked(service.config.WhitelistGlobalFile, func(lines []string) ([]string, bool) {
		kept, change := allowlist.RemoveHost(lines, addr)
		result = change
		return kept, len(change.Removed) != 0
	})
	return result.Removed, err
}
