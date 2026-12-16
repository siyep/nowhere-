package topology

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelink(t *testing.T) {
	g := TopologyIR{Nodes: Nodes{{Name: "a"}, {Name: "b"}, {Name: "c", Host: "192.0.2.1"}}}
	for _, n := range []string{"a", "b"} {
		g.Edges = append(g.Edges, RelayEdgeIR{n, "c", "01", "192.0.2.1", 443, "snell-v6", true})
	}
	if _, e := g.RelinkOnNewIP("c", "192.0.2.2"); e == nil || g.Nodes[2].Host != "192.0.2.1" {
		t.Fatal("unsafe relay")
	}
	for i := range g.Edges {
		g.Edges[i].SendProxy = false
	}
	actions, e := g.RelinkOnNewIP("c", "192.0.2.2")
	if e != nil || len(actions) != 2 || g.Nodes[2].Host != "192.0.2.2" {
		t.Fatal(e, actions)
	}
	for i, a := range actions {
		if a.OldHost != "192.0.2.1" || g.Edges[i].TargetHost != "192.0.2.2" {
			t.Fatal(a)
		}
	}
}
func TestOfflineGolden(t *testing.T) {
	g := TopologyIR{Nodes: sample()}
	for i := range g.Nodes {
		for k, s := range map[string]string{"surge": "N = snell, example.org, 443, psk=fixture, version=6, mode=default", "mihomo": "- name: N\n  type: ss\n  password: fixture", "singbox": `[{"type":"shadowsocks","password":"fixture"}]`} {
			if e := g.Nodes[i].Add(k, []byte(s)); e != nil {
				t.Fatal(e)
			}
		}
	}
	d := t.TempDir()
	a, e := RenderOffline(g, Options{Out: d + "/out"})
	if e != nil || len(a) != 4 {
		t.Fatal(a, e)
	}
	for _, f := range a {
		data, err := os.ReadFile(f.Path)
		if err != nil || f.Count != 2 || f.SHA != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatal(f)
		}
		st, _ := os.Stat(f.Path)
		if st.Mode() != 0600 {
			t.Fatal(st)
		}
		golden := filepath.Join("testdata", filepath.Base(f.Path)+".golden")
		if os.Getenv("UPDATE_95_GOLDEN") == "1" {
			if err := os.WriteFile(golden, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if b, e := os.ReadFile(golden); e != nil || string(b) != string(data) {
			t.Fatal(f.Path, string(data))
		}
	}
	b, _ := json.Marshal([]any{g, a})
	if strings.Contains(string(b), "fixture") {
		t.Fatal("leak")
	}
	p := d + "/override"
	os.WriteFile(p, []byte("# {{.Client}} {{.Count}}\n{{.Body}}"), 0600)
	one, e := RenderOffline(g, Options{Out: d + "/one", Client: "surge", Template: p})
	if e != nil || len(one) != 1 {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(one[0].Path)
	if !strings.HasPrefix(string(raw), "# surge 2\n") {
		t.Fatal("override")
	}
	os.WriteFile(p, []byte(`{{if eq .Client "singbox"}}{{.Missing}}{{end}}{{.Body}}`), 0600)
	if _, e := RenderOffline(g, Options{Out: d + "/failed", Template: p}); e == nil {
		t.Fatal("expected failure")
	}
	if _, e := os.Stat(d + "/failed"); !os.IsNotExist(e) {
		t.Fatal("partial publication")
	}
}
