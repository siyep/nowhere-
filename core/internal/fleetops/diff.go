package fleetops

import (
	"github.com/siyep/nowhere-/core/internal/netdl"
	"slices"
	"strings"
)

type ExpectedBaseline struct {
	Versions map[string]string `json:"versions"`
	Zram     *bool             `json:"zram"`
	RealmUDP int               `json:"realm_udp_timeout"`
}

func (b ExpectedBaseline) Valid() bool {
	for k, v := range b.Versions {
		if _, err := netdl.ParseVersion(v); err != nil || !ValidCore(k) {
			return false
		}
	}
	return b.RealmUDP >= 0
}

type NodeSnapshot struct {
	Schema      int               `json:"schema_version"`
	Versions    map[string]string `json:"versions"`
	SSHPort     int               `json:"ssh_port"`
	Password    *bool             `json:"password_auth"`
	MinDays     *int              `json:"cert_min_days_left"`
	Integrity   *bool             `json:"integrity_ok"`
	Issues      int               `json:"integrity_issues"`
	Zram        bool              `json:"zram"`
	RealmUDP    int               `json:"realm_udp_timeout,omitempty"`
	Ports       map[string]bool   `json:"ports_ok,omitempty"`
	Generations map[string]string `json:"generations,omitempty"`
}
type DriftItem struct {
	Node     string `json:"node"`
	Field    string `json:"field"`
	Severity string `json:"severity"`
}
type DiffMatrix struct {
	Items       []DriftItem `json:"items"`
	Unreachable []string    `json:"unreachable"`
	Checked     int         `json:"checked"`
}

func (d *DiffMatrix) Compare(node string, b ExpectedBaseline, s NodeSnapshot) {
	d.Checked++
	add := func(k, v string) { d.Items = append(d.Items, DriftItem{node, k, v}) }
	if s.SSHPort != 60000 {
		add("ssh_port", "critical")
	}
	if s.Password == nil || *s.Password {
		add("password_auth", "critical")
	}
	if s.MinDays != nil && *s.MinDays < 14 {
		add("cert_min_days_left", "critical")
	}
	if s.Integrity == nil || !*s.Integrity || s.Issues != 0 {
		add("integrity", "critical")
	}
	for _, k := range Cores {
		if v, ok := s.Versions[k]; ok && b.Versions[k] != "" && !same(v, b.Versions[k]) {
			add(k+"_version", "warning")
		}
	}
	if b.Zram != nil && s.Zram != *b.Zram {
		add("zram", "info")
	}
	if _, ok := s.Versions["realm"]; ok && b.RealmUDP > 0 && s.RealmUDP != b.RealmUDP {
		add("realm_udp_timeout", "warning")
	}
}

var Cores = []string{"nowhere", "xray", "snell", "realm"}

func same(a, b string) bool { return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v") }
func Audit(x SSHExecutor, nodes []string, b ExpectedBaseline) DiffMatrix {
	d := DiffMatrix{Items: []DriftItem{}, Unreachable: []string{}}
	for _, n := range nodes {
		s, e := x.RunJSON(n, "doctor", "--smoke", "--json")
		if e != nil || s.Schema != 1 || s.Versions == nil {
			d.Unreachable = append(d.Unreachable, n)
			continue
		}
		d.Compare(n, b, s)
	}
	return d
}
func ValidCore(k string) bool { return slices.Contains(Cores, k) }
