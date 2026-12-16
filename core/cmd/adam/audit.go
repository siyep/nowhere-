package main

import (
	"context"
	"encoding/json"
	"flag"
	"github.com/siyep/nowhere-/core/internal/corepin"
	"github.com/siyep/nowhere-/core/internal/fleet"
	"github.com/siyep/nowhere-/core/internal/fleetops"
	"github.com/siyep/nowhere-/core/internal/integrity"
	"github.com/siyep/nowhere-/core/internal/notify"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func output(out io.Writer, v any, code int) int {
	if json.NewEncoder(out).Encode(v) != nil {
		return 1
	}
	return code
}
func integrityCommand(a []string, out io.Writer) int {
	if len(a) == 0 {
		return 2
	}
	fs := flag.NewFlagSet("integrity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	alerts := fs.Bool("notify", false, "")
	fs.Bool("json", false, "")
	if fs.Parse(a[1:]) != nil || fs.NArg() != 0 {
		return 2
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	if root != "" {
		var e error
		root, e = isolatedRoot(root)
		if e != nil || *alerts {
			return 2
		}
	} else if os.Geteuid() != 0 {
		return 2
	}
	if a[0] == "init" {
		paths := []string{"/usr/local/bin/adam-core", "/usr/local/bin/caddy", "/usr/local/bin/cloudflared"}
		for _, name := range fleetops.Cores {
			paths = append(paths, corepin.Paths(name).Bin)
		}
		if integrity.Init(root, paths) != nil {
			return 1
		}
	} else if a[0] != "verify" {
		return 2
	}
	b, e := integrity.Read(root)
	if e != nil {
		return 2
	}
	r, e := integrity.AuditBaseline(root, b)
	if e != nil {
		return 1
	}
	code := 0
	if !r.OK {
		code = 11
	}
	if *alerts {
		if err := notify.Emit(context.Background(), notify.Event{Type: "integrity", Fingerprint: "baseline", Severity: notify.Critical, Recovery: r.OK}); err != nil && code == 0 {
			code = 1
		}
	}
	return output(out, r, code)
}
func inventoryPath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		if os.Geteuid() != 0 {
			return ""
		}
		base = "/root/.config"
	}
	return filepath.Join(base, "adam", "fleet.json")
}

type remoteNodes fleet.Nodes

func (x remoteNodes) RunJSON(n string, args ...string) (s fleetops.NodeSnapshot, e error) {
	ns := fleet.Nodes(x)
	b, e := fleet.SSH(ns[ns.Find(n)], nil, args...)
	if e == nil {
		e = json.Unmarshal(b, &s)
	}
	return s, e
}
func (x remoteNodes) RunCommand(n string, args ...string) error {
	ns := fleet.Nodes(x)
	_, e := fleet.SSH(ns[ns.Find(n)], nil, args...)
	return e
}
func fleetOps(args []string, out io.Writer, opts cliOpts) int {
	fs := flag.NewFlagSet("fleet", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inv := fs.String("inventory", inventoryPath(), "")
	nodes := fs.String("nodes", "", "")
	fs.Bool("json", false, "")
	alerts := fs.Bool("notify", false, "")
	var o fleetops.CanaryOptions
	var base string
	canary := false
	if args[0] == "upgrade" {
		fs.BoolVar(&canary, "canary", false, "")
		fs.BoolVar(&o.Only, "canary-only", false, "")
		fs.BoolVar(&o.DryRun, "dry-run", false, "")
		fs.StringVar(&o.Core, "core", "", "")
		fs.StringVar(&o.Version, "version", "", "")
		fs.StringVar(&o.First, "canary-node", "", "")
	} else {
		fs.StringVar(&base, "baseline", "", "")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return 2
	}
	ns, e := fleet.Load(*inv)
	if e != nil || len(ns) == 0 {
		return 2
	}
	var names []string
	if *nodes != "" {
		names = strings.Split(*nodes, ",")
	} else {
		for _, n := range ns {
			names = append(names, n.Name)
		}
	}
	for i, n := range names {
		if ns.Find(n) < 0 || slices.Contains(names[:i], n) {
			return 2
		}
	}
	x := remoteNodes(ns)
	if args[0] == "audit" {
		var b fleetops.ExpectedBaseline
		if base != "" && (fleet.ReadPrivate(base, &b) != nil || !b.Valid()) {
			return 2
		}
		d := fleetops.Audit(x, names, b)
		code := 0
		if len(d.Items) > 0 {
			code = 10
		}
		if len(d.Unreachable) > 0 {
			code = 1
		}
		if *alerts {
			for _, n := range names {
				severity := notify.Warning
				failed := slices.Contains(d.Unreachable, n)
				for _, item := range d.Items {
					if item.Node == n {
						failed = true
						if item.Severity == "critical" {
							severity = notify.Critical
						}
					}
				}
				for _, level := range []notify.Severity{notify.Warning, notify.Critical} {
					if notify.Emit(context.Background(), notify.Event{Type: "fleet_audit", NodeID: n, Fingerprint: "audit", Severity: level, Recovery: !failed || level != severity}) != nil && code == 0 {
						code = 1
					}
				}
			}
		}
		return output(out, d, code)
	}
	if !o.DryRun && !opts.AssumeYes || !canary && !o.Only && o.First == "" {
		return 2
	}
	report := fleetops.Canary(x, names, o)
	for _, s := range report.Steps {
		if s.Status == "rollback_failed" || *alerts && s.Status == "rolled_back" {
			c, err := notify.Load(notify.ConfigPath)
			if err != nil || notify.Dispatch(context.Background(), c, notify.StatePath, notify.HTTP{}, notify.Event{Type: "canary", Force: s.Status == "rollback_failed", NodeID: s.Node, Fingerprint: o.Core + ":" + s.Status, Severity: notify.Critical}) != nil {
				report.AlertFailed = true
			}
		}
	}
	return output(out, report, report.Code)
}
func dailyAudit(log func(string, int)) {
	if _, e := os.Stat(integrity.Path); e == nil {
		if code := integrityCommand([]string{"verify", "--notify"}, io.Discard); code != 0 {
			log("integrity verify", code)
		}
	}
	if _, e := os.Stat(inventoryPath()); e == nil {
		a := []string{"audit", "--notify"}
		if _, e := os.Stat("/etc/adam/fleet-baseline.json"); e == nil {
			a = append(a, "--baseline", "/etc/adam/fleet-baseline.json")
		}
		if code := fleetOps(a, io.Discard, cliOpts{}); code != 0 {
			log("fleet audit", code)
		}
	}
}
