package topology

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sample() Nodes { return Nodes{{Name: "edge"}, {Name: "exit", Via: "edge"}} }
func renderFixture(ns Nodes, dir, format string, groups map[string][]row, warn func(string, string)) error {
	ns = append(Nodes(nil), ns...)
	for i, n := range ns {
		for _, v := range groups[n.Name] {
			if format == "surge" {
				if e := ns[i].Add(format, []byte("n = "+v["value"].(string))); e != nil {
					return e
				}
			} else {
				ns[i].Inbounds = map[string][]InboundIR{format: {{ResolvedCreds: v}}}
			}
		}
	}
	_, e := RenderOffline(TopologyIR{Nodes: ns}, Options{Out: filepath.Join(dir, "out"), Warn: warn})
	if e == nil {
		for _, f := range []string{"mihomo.yaml", "egern.yaml"} {
			if e = os.Rename(filepath.Join(dir, "out", f), filepath.Join(dir, f)); e != nil {
				return e
			}
		}
	}
	return e
}
func TestSkipUnavailableRelayAndQuote(t *testing.T) {
	ns := sample()
	ns[0], ns[1] = ns[1], ns[0]
	line, e := quoteSurge("snell, x.org, 443, psk=a #b, version=5")
	if e != nil || !strings.Contains(line, `psk="a #b"`) {
		t.Fatal(e)
	}
	dir := t.TempDir()
	warned := false
	if e := renderFixture(ns, dir, "mihomo", map[string][]row{"exit": {{"name": "old"}}}, func(_, n string) { warned = n == "exit" }); e != nil || !warned {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(dir + "/mihomo.yaml")
	if strings.Contains(string(data), "exit-1") {
		t.Fatal("unbound relay")
	}
}
func TestEgernSnellOptions(t *testing.T) {
	const base = "snell, x.org, 80, psk=test, version="
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		p := egernProxy("n", base+"6, mode="+mode+", reuse=false, tfo=true")["snell"].(row)
		if p["mode"] != mode || p["reuse"] != false || p["tfo"] != true || p["obfs"] != nil {
			t.Fatal(p)
		}
	}
	for _, params := range []string{"6", "5, mode=default", "1"} {
		p := egernProxy("n", base+params)["snell"].(row)
		if _, ok := p["mode"]; ok {
			t.Fatal(p)
		}
	}
	for _, params := range []string{"0", "7", "6, mode=unknown"} {
		if egernProxy("n", base+params) != nil {
			t.Fatal(params)
		}
	}
}

func TestEgernMissingRelay(t *testing.T) {
	ns := sample()
	leaf := ns[1]
	leaf.Name = "leaf"
	leaf.Via = "exit"
	ns = Nodes{leaf, ns[1], ns[0]}
	for _, missing := range []bool{false, true} {
		dir := t.TempDir()
		groups := map[string][]row{}
		for _, n := range ns {
			groups[n.Name] = []row{{"value": "ss, a.org, 443, encrypt-method=aes-128-gcm, password=test"}}
		}
		if missing {
			groups["edge"] = []row{{"value": "snell, b.org, 80, psk=test, version=7"}}
		}
		var warnings []string
		if err := renderFixture(ns, dir, "surge", groups, func(f, n string) { warnings = append(warnings, f+"/"+n) }); err != nil {
			t.Fatal(err)
		}
		b, e := os.ReadFile(dir + "/egern.yaml")
		if e != nil {
			t.Fatal(e)
		}
		if missing {
			if strings.Join(warnings, ",") != "egern/leaf,egern/exit" || strings.Contains(string(b), "-1") || strings.Contains(string(b), "policy_groups") {
				t.Fatal(string(b), warnings)
			}
		} else if len(warnings) > 0 || !strings.Contains(string(b), "prev_hop: edge-1") || !strings.Contains(string(b), "prev_hop: exit-1") {
			t.Fatal(string(b), warnings)
		}
	}
}

func TestLabels(t *testing.T) {
	used := labelSet{}
	if used.claim(" a b ", 1) != "a_b-1" || used.claim("A_b", 1) != "A_b-1-2" {
		t.Fatal(used)
	}
}
