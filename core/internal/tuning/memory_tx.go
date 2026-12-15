package tuning

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
)

func (m Memory) Change(ctx context.Context, action string, o MemoryOptions, dry bool) (MemoryReport, error) {
	if !dry {
		wait, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		f, e := lock.Acquire(wait, m.path("/run/adam-maintain.lock"))
		if e != nil {
			return MemoryReport{}, e
		}
		defer f.Close()
	}
	s, e := m.load()
	if e != nil {
		return MemoryReport{}, e
	}
	r, fs, e := m.probe(s)
	if e != nil {
		return r, e
	}
	switch action {
	case "apply":
		if e = m.plan(s, &r, o, fs); e != nil {
			return r, e
		}
	case "resize":
		if s.Inode == 0 || o.SwapMB < 256 || o.SwapMB > 2048 || o.SwapMB%64 != 0 {
			return r, errors.New("resize needs managed swap and --swap-mb 256..2048 in multiples of 64")
		}
		r.Plan.Swap = o.SwapMB
	case "remove":
		if !r.Managed {
			return r, nil
		}
		r.Plan = MemoryPlan{}
	default:
		return r, errors.New("unknown memory action")
	}
	if !r.Admin {
		return r, errors.New("缺少 CAP_SYS_ADMIN / CAP_SYS_ADMIN required")
	}
	if !r.Systemd && (s.Plan.Zram > 0 || s.Plan.Early) {
		return r, errors.New("systemd is required to manage previously enabled units")
	}
	if r.Plan.Swap != 0 && r.Plan.Swap != s.Plan.Swap {
		reserve := int64(512)
		if _, active := m.swaps()[swapPath]; active {
			reserve += 256
		}
		if int64(r.Plan.Swap)+reserve > r.DiskFree {
			return r, errors.New("insufficient space for safe swap resize")
		}
	}
	if dry {
		return r, nil
	}
	t := memTx{Memory: m, ctx: ctx, state: s}
	if e = t.finish(t.apply(&r, fs, o.Replace, action == "remove")); e != nil {
		return r, e
	}
	result, e := m.Status()
	result.Warnings = r.Warnings
	return result, e
}
func (t *memTx) apply(r *MemoryReport, fs string, replace, remove bool) error {
	s := t.state
	next := map[string]string{}
	old := s.Plan
	if !remove && r.Plan.Early {
		unit, e := t.early(r.RAM)
		if e != nil {
			return e
		}
		next[unitDir+earlyUnit] = unit
	}
	if r.Plan.Zram > 0 {
		next[unitDir+zunit] = zservice
	}
	if r.Systemd {
		// The last rollback action reloads the original unit definitions.
		t.deferUndo(func() error { return t.run("systemctl", "daemon-reload") })
	}
	if r.Plan.Swap > 0 {
		if e := t.disk(r.Plan.Swap, fs, replace); e != nil {
			return e
		}
	}
	if e := t.zram(&r.Plan); e != nil {
		return e
	}
	if r.Plan.Swap == 0 {
		if e := t.disk(0, fs, replace); e != nil {
			return e
		}
	}
	if remove {
		// Restoring a ratio clears its companion byte limit, restore bytes last.
		for path := range s.Original {
			if strings.HasSuffix(path, "_bytes") {
				continue
			}
			if e := t.restoreValue(path); e != nil {
				return e
			}
		}
		for path := range s.Original {
			if e := t.restoreValue(path); e != nil {
				return e
			}
		}
	} else {
		if e := t.kernel(*r, next); e != nil {
			return e
		}
		if r.Systemd {
			if e := t.oom(next); e != nil {
				return e
			}
		}
	}
	changed := !maps.Equal(next, s.Files)
	// Stop only Adam's auxiliary units, while their definitions still exist.
	for _, unit := range []string{earlyUnit, zunit} {
		path := unitDir + unit
		if s.Files[path] != "" && next[path] == "" {
			t.deferUndo(func() error {
				if e := t.run("systemctl", "daemon-reload"); e != nil {
					return e
				}
				return t.run("systemctl", "enable", "--now", unit)
			})
			if e := t.run("systemctl", "disable", "--now", unit); e != nil {
				return e
			}
		}
	}
	if e := t.files(next); e != nil {
		return e
	}
	if r.Systemd && changed {
		if e := t.run("systemctl", "daemon-reload"); e != nil {
			return e
		}
	}
	if remove && r.Systemd {
		if e := t.restoreScores(); e != nil {
			return e
		}
	}
	s.Plan = r.Plan
	if e := t.save(remove); e != nil {
		return e
	}
	for _, unit := range []string{zunit, earlyUnit} {
		if next[unitDir+unit] == "" {
			continue
		}
		existed := unit == zunit && old.Zram > 0 || unit == earlyUnit && old.Early
		if existed && t.run("systemctl", "is-enabled", "--quiet", unit) == nil && t.run("systemctl", "is-active", "--quiet", unit) == nil {
			continue
		}
		if !existed {
			t.deferUndo(func() error { return t.run("systemctl", "disable", "--now", unit) })
		}
		if e := t.run("systemctl", "enable", "--now", unit); e != nil {
			return e
		}
	}
	return nil
}
func (t *memTx) save(remove bool) error {
	path := t.path(memState)
	prev, e := os.ReadFile(path)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if remove {
		return os.Remove(path)
	}
	data, e := json.Marshal(t.state)
	if e != nil {
		return e
	}
	if string(data) == string(prev) {
		return nil
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	if e = config.WriteAtomic(path, data, 0600); e != nil {
		return e
	}
	t.deferUndo(func() error {
		if prev == nil {
			return os.Remove(path)
		}
		return config.WriteAtomic(path, prev, 0600)
	})
	return nil
}

func (m Memory) checks(s *memoryState, r MemoryReport, swaps map[string]swapEntry) map[string]string {
	checks := map[string]string{"capability": "ok", "capacity": "ok", "swapfile": "off", "zram": "off", "sysctl": "off", "thp": "off", "oom": "off"}
	if !r.Admin {
		checks["capability"] = "blocked"
	}
	if r.Available < r.RAM/10 || r.DiskFree < 512 {
		checks["capacity"] = "low"
	}
	result := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "drift"
	}
	if s.Plan.Swap > 0 {
		ino, e := m.inode(swapPath)
		checks["swapfile"] = result(e == nil && ino == s.Inode && swaps[swapPath].Priority == 10 && strings.Contains(m.read("/etc/fstab"), swapLine))
	}
	if s.Plan.Zram > 0 {
		checks["zram"] = result(m.ownsZram(s.Plan) && swaps[zdev].Priority == 100 && m.read(zswap) != "Y" && m.read(zswap) != "1")
	}
	if r.Managed {
		checks["sysctl"] = "ok"
		for k, v := range memValues(r.RAM, s.Plan) {
			if m.read("/proc/sys/vm/"+k) != v {
				checks["sysctl"] = "drift"
			}
		}
		if s.Files[thpDrop] != "" {
			checks["thp"] = "ok"
			for _, line := range strings.Split(strings.TrimSpace(s.Files[thpDrop]), "\n") {
				a := strings.Fields(line)
				if len(a) != 7 || currentValue(m.read(a[1])) != a[6] {
					checks["thp"] = "drift"
				}
			}
		}
		for p, v := range s.Files {
			if strings.HasSuffix(p, "/99-adam-memory.conf") && strings.HasPrefix(p, unitDir) {
				if checks["oom"] != "drift" {
					checks["oom"] = result(m.read(p) == strings.TrimSpace(v))
				}
			}
		}
	}
	return checks
}
