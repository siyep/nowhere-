package topology

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

type InboundIR struct {
	Protocol      string         `json:"protocol"`
	Port          int            `json:"port"`
	Version       int            `json:"version"`
	ResolvedCreds map[string]any `json:"-"`
}
type NodeIR struct {
	Name     string                 `json:"name"`
	Host     string                 `json:"host"`
	Via      string                 `json:"via,omitempty"`
	Inbounds map[string][]InboundIR `json:"-"`
}
type RelayEdgeIR struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Rule       string `json:"rule"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Protocol   string `json:"protocol"`
	SendProxy  bool   `json:"send_proxy"`
}
type TopologyIR struct {
	Nodes Nodes         `json:"nodes"`
	Edges []RelayEdgeIR `json:"edges"`
}
type Nodes []NodeIR
type RealmUpdateAction struct {
	RelayEdgeIR
	OldHost string `json:"old_host"`
}

func (ns Nodes) Find(id string) int {
	for i, n := range ns {
		if n.Name == id {
			return i
		}
	}
	return -1
}

var ident = regexp.MustCompile("^[a-zA-Z0-9_-]{1,63}$")
var invalid = errors.New("invalid topology or unsafe relay")

func (t TopologyIR) ValidateRelayInvariants() error {
	for i, n := range t.Nodes {
		if !ident.MatchString(n.Name) || t.Nodes.Find(n.Name) != i {
			return invalid
		}
		for j := 0; n.Via != ""; j++ {
			k := t.Nodes.Find(n.Via)
			if k < 0 || j >= len(t.Nodes) {
				return invalid
			}
			n = t.Nodes[k]
		}
	}
	seen := map[string]bool{}
	for _, e := range t.Edges {
		k := t.Nodes.Find(e.To)
		key := e.From + "/" + e.Rule
		if seen[key] || k < 0 || t.Nodes.Find(e.From) < 0 || e.From == e.To || !ident.MatchString(e.Rule) || e.TargetPort < 1 || e.TargetPort > 65535 || e.TargetHost != t.Nodes[k].Host {
			return invalid
		}
		seen[key] = true
		if e.SendProxy {
			if strings.HasPrefix(strings.ToLower(e.Protocol), "snell") {
				return invalid
			}
			for _, group := range t.Nodes[k].Inbounds {
				for _, v := range group {
					if v.Port == e.TargetPort && strings.EqualFold(v.Protocol, "snell") {
						return invalid
					}
				}
			}
		}
	}
	return nil
}
func (t *TopologyIR) RelinkOnNewIP(name, ip string) ([]RealmUpdateAction, error) {
	k := t.Nodes.Find(name)
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.IsGlobalUnicast() || addr.Unmap().IsPrivate() || addr.Zone() != "" || k < 0 || t.ValidateRelayInvariants() != nil {
		return nil, invalid
	}
	var actions []RealmUpdateAction
	for i, e := range t.Edges {
		if e.To == name && e.TargetHost != ip {
			old := e.TargetHost
			e.TargetHost = ip
			t.Edges[i] = e
			actions = append(actions, RealmUpdateAction{e, old})
		}
	}
	t.Nodes[k].Host = ip
	return actions, nil
}
