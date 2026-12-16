package fleetops

import (
	"github.com/siyep/nowhere-/core/internal/netdl"
	"slices"
)

type SSHExecutor interface {
	RunJSON(node string, args ...string) (NodeSnapshot, error)
	RunCommand(node string, args ...string) error
}
type CanaryOptions struct {
	Core, Version, First string
	DryRun, Only         bool
}
type Step struct {
	Node   string `json:"node"`
	Status string `json:"status"`
}
type CanaryReport struct {
	AlertFailed bool   `json:"alert_failed,omitempty"`
	Steps       []Step `json:"steps"`
	Code        int    `json:"exit_code"`
}

func (s NodeSnapshot) healthy(k, v string) bool {
	return s.Schema == 1 && s.Integrity != nil && *s.Integrity && s.Issues == 0 && s.Ports[k] && s.Versions[k] != "" && same(s.Versions[k], v)
}
func Canary(x SSHExecutor, nodes []string, o CanaryOptions) CanaryReport {
	r := CanaryReport{}
	if _, e := netdl.ParseVersion(o.Version); e != nil || !ValidCore(o.Core) || len(nodes) == 0 {
		r.Code = 2
		return r
	}
	nodes = slices.Clone(nodes)
	if o.First != "" {
		i := slices.Index(nodes, o.First)
		if i < 0 {
			r.Code = 2
			return r
		}
		copy(nodes[1:i+1], nodes[:i])
		nodes[0] = o.First
	}
	for _, n := range nodes {
		r.Steps = append(r.Steps, Step{n, "skipped_aborted"})
	}
	for i, n := range nodes {
		st := &r.Steps[i].Status
		if i > 0 && o.Only {
			*st = "skipped_canary_only"
			continue
		}
		probe := func() (NodeSnapshot, error) { return x.RunJSON(n, "doctor", "--smoke", "--json") }
		before, e := probe()
		old := before.Versions[o.Core]
		if e != nil || !before.healthy(o.Core, old) {
			*st = "preflight_failed"
			r.Code = 1
			break
		}
		if same(old, o.Version) {
			*st = "current"
			continue
		}
		if o.DryRun {
			*st = "planned"
			continue
		}
		err := x.RunCommand(n, "--yes", "core", "set", o.Core, "--tag", o.Version)
		after, e := probe()
		if err == nil && e == nil && after.healthy(o.Core, o.Version) {
			*st = "verified"
			continue
		}
		// A failed download may not have created a generation. Do not roll
		// back an unrelated snapshot if the old version is already healthy.
		restored := err != nil && e == nil && after.healthy(o.Core, old)
		if !restored {
			generation := before.Generations[o.Core]
			if generation == "" {
				generation = "none"
			}
			if x.RunCommand(n, "--yes", "core", "rollback", o.Core, "--since", generation) == nil {
				s, err := probe()
				restored = err == nil && s.healthy(o.Core, old)
			}
		}
		if restored {
			r.Code = 12
			*st = "rolled_back"
		} else {
			r.Code = 13
			*st = "rollback_failed"
		}
		break
	}
	return r
}
