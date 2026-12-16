package ipsets

import (
	"errors"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const smallBan = `Name: haproxy_ban
Type: hash:ip
Revision: 6
Header: family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0x1a2b3c4d
Size in memory: 312
References: 2
Number of entries: 2
`

// A fake ipset: sets by name, each with its maxelem and members.
type fakeSet struct {
	max     int
	members []string
}

func fake(sets map[string]*fakeSet, calls *[]string) Runner {
	return func(argv ...string) (string, error) {
		*calls = append(*calls, strings.Join(argv, " "))
		switch {
		case argv[1] == "list":
			s, ok := sets[argv[3]]
			if !ok {
				return "", errors.New("The set with the given name does not exist")
			}
			return "Name: " + argv[3] + "\nHeader: family inet hashsize 1024 maxelem " +
				strconv.Itoa(s.max) + " bucketsize 12\n", nil
		case argv[1] == "create":
			if _, ok := sets[argv[2]]; ok {
				return "", errors.New("set with the same name already exists")
			}
			max := 65536
			for i, a := range argv {
				if a == "maxelem" {
					max, _ = strconv.Atoi(argv[i+1])
				}
			}
			sets[argv[2]] = &fakeSet{max: max}
		case argv[1] == "destroy":
			delete(sets, argv[2])
		case argv[1] == "save":
			out := "create " + argv[2] + " hash:ip family inet\n"
			for _, m := range sets[argv[2]].members {
				out += "add " + argv[2] + " " + m + "\n"
			}
			return out, nil
		case argv[1] == "-exist" && argv[2] == "restore":
			raw, err := os.ReadFile(argv[4])
			if err != nil {
				return "", err
			}
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				f := strings.Fields(line)
				sets[f[1]].members = append(sets[f[1]].members, f[2:]...)
			}
		case argv[1] == "swap":
			sets[argv[2]], sets[argv[3]] = sets[argv[3]], sets[argv[2]]
		}
		return "", nil
	}
}

func TestHeaderMaxElem(t *testing.T) {
	if n, ok := HeaderMaxElem(smallBan); !ok || n != 65536 {
		t.Fatalf("got %d %v", n, ok)
	}
	if _, ok := HeaderMaxElem("Name: x\n"); ok {
		t.Fatal("no header, no maxelem")
	}
}

func TestRestoreLinesRenameOnlyTheMembers(t *testing.T) {
	saved := "create haproxy_ban hash:ip family inet hashsize 1024 maxelem 65536\n" +
		"add haproxy_ban 192.0.2.1\nadd haproxy_ban 192.0.2.2 timeout 300\nadd other 192.0.2.9\n"
	got := RestoreLines(saved, "haproxy_ban", "haproxy_ban_grow")
	want := []string{"add haproxy_ban_grow 192.0.2.1", "add haproxy_ban_grow 192.0.2.2 timeout 300"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestEnsureCreatesGrowsAndLeavesAlone(t *testing.T) {
	spec := Spec{Name: "haproxy_ban", Type: "hash:ip", MaxElem: BanMaxElem}
	var calls []string

	// Missing: created with the room asked for.
	sets := map[string]*fakeSet{}
	if did, err := Ensure(fake(sets, &calls), spec); err != nil || did != "created" {
		t.Fatalf("%s %v", did, err)
	}
	if sets["haproxy_ban"].max != BanMaxElem {
		t.Fatalf("maxelem %d", sets["haproxy_ban"].max)
	}

	// An older host's smaller set keeps every member and gets the room.
	sets = map[string]*fakeSet{"haproxy_ban": {max: 65536, members: []string{"192.0.2.1", "192.0.2.2"}}}
	calls = nil
	if did, err := Ensure(fake(sets, &calls), spec); err != nil || did != "grown" {
		t.Fatalf("%s %v (%q)", did, err, calls)
	}
	if sets["haproxy_ban"].max != BanMaxElem || len(sets["haproxy_ban"].members) != 2 {
		t.Fatalf("after growing: %+v", sets["haproxy_ban"])
	}
	if _, left := sets[TempName("haproxy_ban")]; left {
		t.Fatal("the temporary set is left behind")
	}

	// Big enough already: untouched.
	calls = nil
	if did, err := Ensure(fake(sets, &calls), spec); err != nil || did != "ok" || len(calls) != 1 {
		t.Fatalf("%s %v %q", did, err, calls)
	}
}

func TestTempNameFitsIpsetNames(t *testing.T) {
	if n := TempName(strings.Repeat("x", 40)); len(n) != 31 {
		t.Fatalf("%q", n)
	}
	if TempName("haproxy_ban") != "haproxy_ban_grow" {
		t.Fatal("temp name")
	}
	// A 31-byte set name must never collide with its own temporary copy.
	maxLen := strings.Repeat("a", 31)
	if n := TempName(maxLen); len(n) > 31 || n == maxLen {
		t.Fatalf("31-byte TempName collided or overflowed: %q", n)
	}
	alreadyGrow := strings.Repeat("b", 26) + "_grow"
	if n := TempName(alreadyGrow); len(n) > 31 || n == alreadyGrow {
		t.Fatalf("31-byte _grow TempName collided or overflowed: %q", n)
	}
}

func TestEnsureRecoversFromConcurrentCreate(t *testing.T) {
	spec := Spec{Name: "haproxy_ban_exempt", Type: "hash:net"}
	sets := map[string]*fakeSet{}
	calls := 0
	raceRunner := func(argv ...string) (string, error) {
		calls++
		switch argv[1] {
		case "list":
			if s, ok := sets[argv[3]]; ok {
				return "Name: " + argv[3] + "\nHeader: family inet maxelem " + strconv.Itoa(s.max) + "\n", nil
			}
			return "", errors.New("does not exist")
		case "create":
			// Simulate another process creating the set between State() and create.
			sets[argv[2]] = &fakeSet{max: 65536}
			return "", errors.New("set with the same name already exists")
		}
		return "", nil
	}
	did, err := Ensure(raceRunner, spec)
	if err != nil || did != "ok" {
		t.Fatalf("expected concurrent create recovery to return ok, got %q %v (calls=%d)", did, err, calls)
	}
}
