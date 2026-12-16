package doctor

import (
	"context"
	"github.com/siyep/nowhere-/core/internal/corepin"
	"github.com/siyep/nowhere-/core/internal/fleetops"
	"github.com/siyep/nowhere-/core/internal/integrity"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (r *Report) audit(root string) {
	for _, c := range r.Certificates {
		if r.MinDays == nil || c.Days < *r.MinDays {
			v := c.Days
			r.MinDays = &v
		}
	}
	b, e := integrity.Read(root)
	if os.IsNotExist(e) {
		return
	}
	ok := false
	r.Integrity = &ok
	r.Issues = 1
	if e == nil {
		a, e := integrity.AuditBaseline(root, b)
		if e == nil {
			ok = a.OK
			r.Issues = len(a.Issues)
		}
	}
}
func smokeSSHPort(list []int, conn string) int {
	for _, p := range list {
		if p != 60000 {
			return p
		}
	}
	if len(list) > 0 {
		return list[0]
	}
	if f := strings.Fields(conn); len(f) == 4 {
		if p, e := strconv.ParseUint(f[3], 10, 16); e == nil {
			return int(p)
		}
	}
	return 0
}
func (r Report) Smoke() fleetops.NodeSnapshot {
	s := fleetops.NodeSnapshot{Schema: 1, MinDays: r.MinDays, Integrity: r.Integrity, Issues: r.Issues, Zram: r.Memory["zram"] == "ok", Versions: map[string]string{}, Ports: map[string]bool{}, Generations: map[string]string{}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	paths := ports.DiscoverForAudit(ctx)
	s.SSHPort = smokeSSHPort(paths.SSHPorts, os.Getenv("SSH_CONNECTION"))
	if data, e := exec.CommandContext(ctx, "sshd", "-T").Output(); e == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if v, ok := strings.CutPrefix(line, "passwordauthentication "); ok {
				on := v != "no"
				s.Password = &on
			}
		}
	}
	checks := ports.CollectListeners(paths).Entries
	active := map[string]string{"xray": r.Services.Xray.State, "snell": r.Services.Snell.State, "nowhere": r.Services.Nowhere.State, "realm": r.Services.Realm.State}
	baseline, _ := integrity.Read("")
	for _, name := range fleetops.Cores {
		p := corepin.Paths(name)
		if !isExec(p.Bin) {
			continue
		}
		s.Versions[name] = "unknown"
		if l := p.List(); len(l) > 0 {
			s.Generations[name] = filepath.Base(l[0])
		}
		if name == "realm" {
			s.RealmUDP = realm.UDPTimeout()
		}
		if s.Integrity == nil || !*s.Integrity || baseline.Binaries[p.Bin] == "" {
			continue
		}
		var v string
		switch name {
		case "xray":
			v, _ = xray.Version(ctx)
		case "snell":
			v, _ = snell.Version(ctx)
		case "nowhere":
			v, _ = nowhere.Version(ctx)
		case "realm":
			data, e := exec.CommandContext(ctx, p.Bin, "--version").Output()
			if f := strings.Fields(string(data)); e == nil && len(f) > 0 {
				v = f[0]
				if len(f) > 1 && strings.EqualFold(v, "realm") {
					v = f[1]
				}
			}
		}
		if _, e := netdl.ParseVersion(v); e != nil {
			continue
		}
		s.Versions[name] = strings.TrimSpace(v)
		ok := active[name] == "active" || active[name] == "running"
		count := 0
		for _, c := range checks {
			if c.Service == name {
				count++
				listening, e := ports.Listening(ctx, "", c.Port, c.Proto)
				ok = ok && e == nil && listening
			}
		}
		s.Ports[name] = ok && (count > 0 || name == "nowhere" && r.Services.Nowhere.Role == "egress")
	}
	return s
}
