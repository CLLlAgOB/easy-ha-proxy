package pyyaml

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadReportsScalarAliases(t *testing.T) {
	value, aliases, err := LoadAliases([]byte("name: &label example\ncopy: *label\n"))
	if err != nil || !aliases || value.(*Map).Value("copy") != "example" {
		t.Fatalf("scalar alias was not recognized: aliases=%t, err=%v", aliases, err)
	}
}

func TestYAMLBudgetChargesBothUsesOfASubtree(t *testing.T) {
	shared := &yaml.Node{Kind: yaml.ScalarNode, Value: "example"}
	alias := &yaml.Node{Kind: yaml.AliasNode, Alias: shared}
	root := &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{shared, alias}}
	budget := yamlBudget{cache: map[*yaml.Node]yamlCost{}, active: map[*yaml.Node]bool{}}
	got, err := budget.count(root, 1)
	if err != nil || got.bytes != 14 || got.nodes != 4 {
		t.Fatalf("unexpected expansion cost: %+v, %v", got, err)
	}
	// An already-accounted subtree can be large without allocating its contents.
	budget.cache[shared] = yamlCost{nodes: maxYAMLNodes/2 + 1, bytes: 7, height: 1}
	delete(budget.cache, alias)
	delete(budget.cache, root)
	if _, err := budget.count(root, 1); err == nil {
		t.Fatal("combined subtree cost exceeded the node budget")
	}
}

func TestIndexedMapMaintainsOrderAndLookup(t *testing.T) {
	var document strings.Builder
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&document, "key%d: %d\n", i, i)
	}
	value, err := Load([]byte(document.String()))
	if err != nil {
		t.Fatal(err)
	}
	m := value.(*Map)
	m.Delete("key0")
	m.Set("key10", "new")
	m.Set("key0", int64(0))
	keys := m.Keys()
	if keys[0] != "key1" || keys[len(keys)-1] != "key0" || m.Value("key10") != "new" || m.Value("key63") != int64(63) {
		t.Fatal("ordered map lost an entry or changed its position")
	}
}
