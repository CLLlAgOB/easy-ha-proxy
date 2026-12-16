// Package ipsets creates the kernel address sets the ban firewall reads and
// grows them when a release asks for more room.
//
// "ipset create -exist" only ignores a set that already exists with the same
// options: asking for a larger maxelem on a host whose set was made smaller
// fails, and every later create with it too. Ensure therefore reads the set's
// header first and, when it is too small, builds a larger copy beside it and
// swaps the two -- the iptables rules name the set, so they follow the swap
// and the firewall never runs without it.
package ipsets

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// BanMaxElem is room for bans: the kernel's default of 65536 is what a
// botnet of that many addresses fills, after which "ipset restore" stops at
// "Hash is full" and which bans reach the kernel depends on their order.
const BanMaxElem = 262144

// Runner runs a command and returns its standard output, or an error when it
// could not run or exited non-zero.
type Runner func(argv ...string) (string, error)

// Spec is one set: its name, type ("hash:ip", "hash:net"), any options after
// the family (such as "timeout 0") and the room it needs.
type Spec struct {
	Name    string
	Type    string
	Extra   []string
	MaxElem int
}

// CreateArgs is the ipset command that creates the set under name.
func (s Spec) CreateArgs(name string) []string {
	args := []string{"ipset", "create", name, s.Type, "family", "inet"}
	args = append(args, s.Extra...)
	if s.MaxElem > 0 {
		args = append(args, "maxelem", strconv.Itoa(s.MaxElem))
	}
	return args
}

var maxElemRE = regexp.MustCompile(`\bmaxelem (\d+)\b`)

// HeaderMaxElem reads maxelem from "ipset list -t" output.
func HeaderMaxElem(listing string) (int, bool) {
	for _, line := range strings.Split(listing, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Header:") {
			continue
		}
		if m := maxElemRE.FindStringSubmatch(line); m != nil {
			n, err := strconv.Atoi(m[1])
			return n, err == nil
		}
	}
	return 0, false
}

// State says what Ensure would do: "ok", "create" or "grow".
func State(run Runner, s Spec) string {
	out, err := run("ipset", "list", "-t", s.Name)
	if err != nil {
		return "create"
	}
	if have, ok := HeaderMaxElem(out); ok && s.MaxElem > 0 && have < s.MaxElem {
		return "grow"
	}
	return "ok"
}

// Ensure creates the set if it is missing and grows it if it is smaller
// than asked. It reports what it did ("ok", "created", "grown").
// Serialized across processes so concurrent apply/controld runs do not race
// on creation or temporary grow sets.
func Ensure(run Runner, s Spec) (string, error) {
	unlock := lockSets()
	defer unlock()
	switch State(run, s) {
	case "create":
		args := append(s.CreateArgs(s.Name), "-exist")
		if _, err := run(args...); err != nil {
			// Re-check in case another process created it concurrently.
			switch State(run, s) {
			case "ok":
				return "ok", nil
			case "grow":
				if gerr := grow(run, s); gerr != nil {
					return "", gerr
				}
				return "grown", nil
			}
			return "", fmt.Errorf("create ipset %s: %w", s.Name, err)
		}
		return "created", nil
	case "grow":
		if err := grow(run, s); err != nil {
			return "", err
		}
		return "grown", nil
	}
	return "ok", nil
}

// TempName is the name of the larger copy (ipset names stop at 31 bytes).
// The prefix is truncated before appending the suffix so a 31-byte source name
// never collides with itself.
func TempName(name string) string {
	t := tempNameWithSuffix(name, "_grow")
	if t == name {
		t = tempNameWithSuffix(name, "_grw1")
	}
	return t
}

func tempNameWithSuffix(name, suffix string) string {
	if len(name)+len(suffix) > 31 {
		name = name[:31-len(suffix)]
	}
	return name + suffix
}

func growTempName(name string) string {
	suffix := fmt.Sprintf("_g%x", os.Getpid()&0xffff)
	t := tempNameWithSuffix(name, suffix)
	if t == name {
		t = tempNameWithSuffix(name, "_grw1")
	}
	return t
}

// RestoreLines turns "ipset save" output for one set into restore lines for
// another: only its "add" lines, renamed. The create line is left out, the
// copy already exists with the new size.
func RestoreLines(saved, from, to string) []string {
	var lines []string
	prefix := "add " + from + " "
	for _, line := range strings.Split(saved, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, "add "+to+" "+strings.TrimPrefix(line, prefix))
		}
	}
	return lines
}

func grow(run Runner, s Spec) error {
	tmp := growTempName(s.Name)
	_, _ = run("ipset", "destroy", tmp)
	if _, err := run(s.CreateArgs(tmp)...); err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	saved, err := run("ipset", "save", s.Name)
	if err != nil {
		_, _ = run("ipset", "destroy", tmp)
		return fmt.Errorf("save %s: %w", s.Name, err)
	}
	if lines := RestoreLines(saved, s.Name, tmp); len(lines) > 0 {
		f, err := os.CreateTemp("", "ipset-grow-*.txt")
		if err != nil {
			_, _ = run("ipset", "destroy", tmp)
			return err
		}
		name := f.Name()
		defer os.Remove(name)
		_, werr := f.WriteString(strings.Join(lines, "\n") + "\n")
		cerr := f.Close()
		if werr != nil || cerr != nil {
			_, _ = run("ipset", "destroy", tmp)
			return fmt.Errorf("write %s: %v %v", name, werr, cerr)
		}
		if _, err := run("ipset", "-exist", "restore", "-file", name); err != nil {
			_, _ = run("ipset", "destroy", tmp)
			return fmt.Errorf("copy %s into %s: %w", s.Name, tmp, err)
		}
	}
	if _, err := run("ipset", "swap", s.Name, tmp); err != nil {
		_, _ = run("ipset", "destroy", tmp)
		return fmt.Errorf("swap %s with %s: %w", s.Name, tmp, err)
	}
	// The old, smaller set now carries the temporary name.
	if _, err := run("ipset", "destroy", tmp); err != nil {
		return fmt.Errorf("destroy %s: %w", tmp, err)
	}
	return nil
}
