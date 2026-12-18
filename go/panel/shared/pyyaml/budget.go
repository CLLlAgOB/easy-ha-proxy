package pyyaml

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

const (
	maxYAMLDepth = 64
	maxYAMLNodes = 125000
	maxYAMLBytes = 32 * 1024 * 1024
)

type yamlCost struct {
	nodes, bytes, height int
}

type yamlBudget struct {
	cache   map[*yaml.Node]yamlCost
	active  map[*yaml.Node]bool
	aliases bool
}

// Compute each subtree once, then charge its fully expanded cost at every
// use. Later emitters may walk every occurrence even if decoding shares it.
func (b *yamlBudget) count(node *yaml.Node, depth int) (yamlCost, error) {
	if depth > maxYAMLDepth {
		return yamlCost{}, fmt.Errorf("YAML document nesting limit exceeded")
	}
	if node == nil || b.active[node] {
		return yamlCost{}, fmt.Errorf("recursive YAML alias")
	}
	if cost, ok := b.cache[node]; ok {
		if depth+cost.height-1 > maxYAMLDepth {
			return yamlCost{}, fmt.Errorf("YAML document nesting limit exceeded")
		}
		return cost, nil
	}
	b.active[node] = true
	defer delete(b.active, node)
	children := node.Content
	if node.Kind == yaml.AliasNode {
		b.aliases = true
		children = []*yaml.Node{node.Alias}
	}
	cost := yamlCost{nodes: 1, bytes: len(node.Value), height: 1}
	for _, child := range children {
		part, err := b.count(child, depth+1)
		if err != nil {
			return yamlCost{}, err
		}
		cost.nodes += part.nodes
		cost.bytes += part.bytes
		cost.height = max(cost.height, part.height+1)
		if cost.nodes > maxYAMLNodes || cost.bytes > maxYAMLBytes {
			return yamlCost{}, fmt.Errorf("YAML expansion limit exceeded")
		}
	}
	b.cache[node] = cost
	return cost, nil
}
