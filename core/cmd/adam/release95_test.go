package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/siyep/nowhere-/core/internal/fleet"
	"github.com/siyep/nowhere-/core/internal/topology"
)

func TestRenderCLIPrivate(t *testing.T) {
	d := t.TempDir()
	ns := fleet.Nodes{{Name: "edge", Host: "edge.example.org", Port: 60000, User: "root", Identity: "/tmp/id"}}
	if err := ns.Save(d + "/fleet.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(d+"/edge", 0700); err != nil {
		t.Fatal(err)
	}
	for k, s := range map[string]string{"surge": "N = snell, example.org, 443, psk=privatefixture, version=6, mode=default", "mihomo": "- name: N\n  type: ss\n  password: privatefixture", "singbox": `[{"type":"shadowsocks","password":"privatefixture"}]`} {
		if err := os.WriteFile(d+"/edge/"+k+".raw", []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, log bytes.Buffer
	var files []topology.Artifact
	args := []string{"export", "render", "--all", "--inventory", d + "/fleet.json", "--fragments", d, "--out", d + "/out", "--json"}
	if code := run(args, &out, &log); code != 0 || json.Unmarshal(out.Bytes(), &files) != nil || len(files) != 4 || strings.Contains(out.String()+log.String(), "privatefixture") {
		t.Fatalf("invalid render response (code %d)", code)
	}
	if err := os.Chmod(d+"/edge/surge.raw", 0644); err != nil {
		t.Fatal(err)
	}
	if code := run(args, &out, &log); code != 2 {
		t.Fatal(code)
	}
}

func TestRelinkRequiresYes(t *testing.T) {
	p := t.TempDir() + "/fleet.json"
	ns := fleet.Nodes{{Name: "exit", Host: "exit.example.org", Port: 60000, User: "root", Identity: "/tmp/id"}}
	if err := ns.Save(p); err != nil {
		t.Fatal(err)
	}
	args := []string{"fleet", "relink", "--inventory", p, "--node", "exit", "--new-ip", "203.0.113.11", "--apply"}
	var out bytes.Buffer
	if code := run(args, &out, &out); code != 2 {
		t.Fatal(code)
	}
	if got, e := fleet.Load(p); e != nil || got[0] != ns[0] {
		t.Fatal(got, e)
	}
	if code := run(append(args, "--yes"), &out, &out); code != 0 {
		t.Fatal(code, out.String())
	}
}
