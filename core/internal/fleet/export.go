package fleet

import (
	"github.com/siyep/nowhere-/core/internal/topology"
)

func (ns Nodes) Topology() topology.TopologyIR {
	var t topology.TopologyIR
	for _, n := range ns {
		t.Nodes = append(t.Nodes, topology.NodeIR{Name: n.Name, Host: n.Host, Via: n.Via})
	}
	return t
}
func (ns Nodes) Gather(r Remote) (topology.TopologyIR, error) {
	t := ns.Topology()
	if e := ns.Validate(); e != nil {
		return t, e
	}
	for _, format := range []string{"surge", "mihomo", "singbox"} {
		for i, n := range ns {
			b, e := r(n, nil, "export", "--format", format, "--raw")
			if e != nil {
				return t, e
			}
			if e = t.Nodes[i].Add(format, b); e != nil {
				return t, e
			}
		}
	}
	return t, nil
}
func (ns Nodes) Export(dest string, r Remote) error { return ns.ExportWithWarnings(dest, r, nil) }
func (ns Nodes) ExportWithWarnings(dest string, r Remote, warn func(string, string)) error {
	t, e := ns.Gather(r)
	if e != nil {
		return e
	}
	_, e = topology.RenderOffline(t, topology.Options{Out: dest, Warn: warn})
	return e
}
