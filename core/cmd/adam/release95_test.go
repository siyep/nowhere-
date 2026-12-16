package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/siyep/nowhere-/core/internal/notify"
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
	for _, tmpl := range []string{"{{", "{{.Missing}}", "no body"} {
		if err := os.WriteFile(d+"/template", []byte(tmpl), 0600); err != nil {
			t.Fatal(err)
		}
		if code := run(append(args, "--template", d+"/template", "--out", d+"/invalid"), &out, &log); code != 2 {
			t.Fatal(tmpl, code)
		}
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

func TestRestoreRollbackFailure(t *testing.T) {
	var sent []notify.Event
	send := func(_ context.Context, e notify.Event) error { sent = append(sent, e); return errors.New("offline") }
	if e := restoreRelinkResult(0, "exit", send); e != nil {
		t.Fatal(e)
	}
	for _, code := range []int{1, 13} {
		if got := restoreExit(restoreRelinkResult(code, "exit", send)); got != code {
			t.Fatal(got)
		}
	}
	if len(sent) != 1 || sent[0].NodeID != "exit" || !sent[0].Force || sent[0].Severity != notify.Critical {
		t.Fatal(sent)
	}
}

func TestInventoryWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	want := ""
	if os.Geteuid() == 0 {
		want = "/root/.config/adam/fleet.json"
	}
	if got := inventoryPath(); got != want {
		t.Fatal(got)
	}
}
