// Package appliedstate stores the privileged record of an applied configuration.
package appliedstate

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"golang.org/x/sys/unix"
)

const Directory = "/var/lib/easy-ha-proxy/haproxy-config-guard"

// AutheliaNotReloaded exists while files of the Authelia stack are newer than
// what its containers have read.
const AutheliaNotReloaded = Directory + "/authelia-not-reloaded"

const (
	stateFile   = "applied.json"
	legacyFile  = "transaction.json"
	legacyLimit = 32 * 1024 * 1024
)

type State struct {
	ConfigSHA string            `json:"haproxy_cfg_sha256"`
	SourceSHA map[string]string `json:"source_sha256"`
}

func validDigest(value string) bool {
	_, err := hex.DecodeString(value)
	return len(value) == 64 && err == nil
}

func (s State) valid() bool {
	if !validDigest(s.ConfigSHA) {
		return false
	}
	for _, name := range []string{"vars.yml", "websites.yml", "tcp.yml"} {
		if !validDigest(s.SourceSHA[name]) {
			return false
		}
	}
	return true
}

func openDirectory(path string, create bool) (*os.File, error) {
	mode := uint32(0)
	if create {
		mode = 0o700
	}
	dir, err := hostfile.OpenDirectory(path, mode)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		dir.Close()
		return nil, err
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		dir.Close()
		return nil, fmt.Errorf("applied HAProxy state directory must be private and owned by the agent")
	}
	return dir, nil
}

func openState(dir *os.File, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 || st.Nlink != 1 || st.Size > limit {
		return nil, fmt.Errorf("invalid privileged HAProxy state file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("privileged HAProxy state exceeds the size limit")
	}
	return data, err
}

// Load falls back only to a confirmed legacy transaction in the same private
// directory. The caller still verifies the active file and all YAML digests.
func Load(path string) (State, error) {
	dir, err := openDirectory(path, false)
	if err != nil {
		return State{}, err
	}
	defer dir.Close()
	var state State
	raw, err := openState(dir, stateFile, 4096)
	if errors.Is(err, os.ErrNotExist) {
		var legacy struct {
			Status    string            `json:"state"`
			ConfigSHA string            `json:"candidate_sha256"`
			SourceSHA map[string]string `json:"candidate_source_sha256"`
		}
		raw, err = openState(dir, legacyFile, legacyLimit)
		if err != nil {
			return State{}, err
		}
		if json.Unmarshal(raw, &legacy) != nil || legacy.Status != "confirmed" {
			return State{}, fmt.Errorf("no confirmed HAProxy state")
		}
		state = State{legacy.ConfigSHA, legacy.SourceSHA}
	} else if err != nil {
		return State{}, err
	} else if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, err
	}
	if !state.valid() {
		return State{}, fmt.Errorf("invalid applied HAProxy hashes")
	}
	return state, nil
}

func Store(path string, state State) error {
	if !state.valid() {
		return fmt.Errorf("invalid applied HAProxy hashes")
	}
	dir, err := openDirectory(path, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return hostfile.WriteAtomicAt(dir, stateFile, append(data, '\n'), 0o600)
}
