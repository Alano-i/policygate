package nodeparser

import (
	"fmt"
	"maps"

	"policygate/gateway/internal/panel/api"
)

// Reserve active names first. A disabled draft must never displace a
// subscription (or become another node's relay) just to test it.
func disabledProbeTags(records, active []api.M) map[int]string {
	used := map[string]bool{}
	for _, o := range active {
		used[api.S(o, "tag")] = true
	}
	tags := map[int]string{}
	for i, rec := range records {
		if rec["enabled"] != false || api.Obj(rec["outbound"]) == nil {
			continue
		}
		base := api.S(api.Obj(rec["outbound"]), "tag")
		name := base
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s #%d", base, n)
		}
		used[name] = true
		tags[i] = name
	}
	return tags
}

func ProbeSnapshot(s *api.State, target string) ([]api.M, error) {
	inv, err := ProbeInventory(s, target)
	return inv.Nodes, err
}

func ProbeInventory(s *api.State, target string) (Inventory, error) {
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	records, err := manual(s)
	if err != nil {
		return Inventory{}, err
	}
	inv, err := merge(s, records)
	if err != nil {
		return Inventory{}, err
	}
	for i, name := range disabledProbeTags(records, inv.Nodes) {
		if name == target {
			o := maps.Clone(api.Obj(records[i]["outbound"]))
			o["tag"] = name
			inv.Nodes = append(inv.Nodes, o)
			break
		}
	}
	return inv, nil
}
