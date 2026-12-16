package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/fleet"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/notify"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/topology"
	"io"
	"os"
	"path/filepath"
	"time"
)

func remoteRelink(opts cliOpts) int {
	if !opts.NonInteractive || !opts.AssumeYes || os.Geteuid() != 0 || os.Getenv("SSH_CONNECTION") == "" || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return 2
	}
	var a topology.RealmUpdateAction
	if json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&a) != nil {
		return 2
	}
	t := topology.TopologyIR{Nodes: topology.Nodes{{Name: a.From}, {Name: a.To, Host: a.TargetHost}}, Edges: []topology.RelayEdgeIR{a.RelayEdgeIR}}
	if t.ValidateRelayInvariants() != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if realm.Relink(ctx, service.Controller{Init: service.DetectInit(""), Runner: execx.Runner{}}, a) != nil {
		return 1
	}
	return 0
}
func relinkCommand(args []string, out io.Writer, opts cliOpts) int {
	fs := flag.NewFlagSet("relink", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inv := fs.String("inventory", inventoryPath(), "")
	node := fs.String("node", "", "")
	ip := fs.String("new-ip", "", "")
	apply := fs.Bool("apply", false, "")
	render := fs.Bool("re-export", false, "")
	dest := fs.String("out", "", "")
	fs.Bool("json", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *node == "" || *apply && !opts.AssumeYes || *render && !*apply {
		return 2
	}
	if _, e := migrationIP(*ip); e != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, e := lock.Acquire(ctx, *inv+".lock")
	if e != nil {
		return 1
	}
	defer l.Close()
	ns, e := fleet.Load(*inv)
	if e != nil || ns.Find(*node) < 0 {
		return 2
	}
	t := ns.Topology()
	edges := *inv + ".relays.json"
	if e = fleet.ReadPrivate(edges, &t.Edges); e != nil && !os.IsNotExist(e) {
		return 2
	}
	actions, e := t.RelinkOnNewIP(*node, *ip)
	if e != nil {
		return 2
	}
	if !*apply {
		return output(out, actions, 0)
	}
	if *render && *dest == "" {
		*dest = filepath.Join(filepath.Dir(*inv), fmt.Sprintf("profiles-%d", time.Now().UnixNano()))
	}
	if *render {
		if _, e = os.Lstat(*dest); !os.IsNotExist(e) {
			return 2
		}
	}
	// Check the actual destination before trusting a relay protocol label.
	for _, a := range actions {
		if !a.SendProxy {
			continue
		}
		i := ns.Find(*node)
		dest := ns[i]
		dest.Host = *ip
		raw, err := fleet.SSH(dest, nil, "export", "--format", "surge", "--raw")
		if err != nil {
			return 1
		}
		if t.Nodes[i].Add("surge", raw) != nil || t.ValidateRelayInvariants() != nil {
			return 2
		}
		break
	}
	send := func(a topology.RealmUpdateAction) error {
		data, _ := json.Marshal(a)
		_, e := fleet.SSH(ns[ns.Find(a.From)], data, "--yes", "fleet", "_relink")
		return e
	}
	done := 0
	rollback := func() int {
		code := 1
		for i := done - 1; i >= 0; i-- {
			a := actions[i]
			a.TargetHost, a.OldHost = a.OldHost, a.TargetHost
			if send(a) != nil {
				code = 13
			}
		}
		return code
	}
	for _, a := range actions {
		if send(a) != nil {
			return rollback()
		}
		done++
	}
	index := ns.Find(*node)
	old := ns[index].Host
	ns[index].Host = *ip
	if ns.Save(*inv) != nil {
		return rollback()
	}
	if len(actions) > 0 {
		if e = saveEdges(edges, t.Edges); e != nil {
			ns[index].Host = old
			if ns.Save(*inv) != nil {
				rollback()
				return 13
			}
			return rollback()
		}
	}
	var files []topology.Artifact
	if *render {
		g, e := ns.Gather(fleet.SSH)
		if e != nil {
			return 1
		}
		files, e = topology.RenderOffline(g, topology.Options{Out: *dest})
		if e != nil {
			return 1
		}
	}
	return output(out, map[string]any{"updated": done, "files": files}, 0)
}
func saveEdges(path string, edges []topology.RelayEdgeIR) error {
	data, e := json.MarshalIndent(edges, "", "  ")
	if e != nil {
		return e
	}
	return config.WriteAtomic(path, data, 0600)
}
func afterRestore(g guide, opts cliOpts, inv, node, ip string, apply bool) error {
	if !apply && g.ui.IsTerminal() && !opts.NonInteractive {
		ok, e := g.confirm("恢复已完成。更新主控清单、同步上游 Realm 并重新导出四端配置？", false)
		if e != nil {
			return e
		}
		apply = ok
	}
	if !apply {
		return nil
	}
	opts.AssumeYes = true
	code := relinkCommand([]string{"--inventory", inv, "--node", node, "--new-ip", ip, "--apply", "--re-export"}, g.out, opts)
	return restoreRelinkResult(code, node, notify.Emit)
}

var errRelayRollback = errors.New("restore completed, relay rollback failed; verify upstream rules immediately")

func restoreExit(err error) int {
	if errors.Is(err, errRelayRollback) {
		return 13
	}
	return 1
}
func restoreRelinkResult(code int, node string, emit func(context.Context, notify.Event) error) error {
	if code == 13 {
		err := emit(context.Background(), notify.Event{Type: "relink", NodeID: node, Severity: notify.Critical, Fingerprint: "restore:rollback_failed", Force: true})
		return errors.Join(errRelayRollback, err)
	}
	if code != 0 {
		return errors.New("restore completed, verify relay and profile state")
	}
	return nil
}
