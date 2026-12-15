package tuning

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/siyep/nowhere-/core/internal/config"
)

const (
	sysDrop   = "/etc/sysctl.d/99-z-adam-memory.conf"
	thpDrop   = "/etc/tmpfiles.d/adam-memory.conf"
	thpDir    = "/sys/kernel/mm/transparent_hugepage/"
	earlyUnit = "adam-earlyoom.service"
)

func memValues(ram int, p MemoryPlan) map[string]string {
	cluster, water := 1, 20
	if p.Zram > 0 {
		cluster = 0
	}
	if ram >= 900 {
		water = 50
	}
	return map[string]string{
		"swappiness": strconv.Itoa(p.Swappiness), "page-cluster": strconv.Itoa(cluster),
		"vfs_cache_pressure": "50", "dirty_background_ratio": "5", "dirty_ratio": "15",
		"min_free_kbytes":        strconv.Itoa(min(65536, max(16384, ram*1024/50))),
		"watermark_scale_factor": strconv.Itoa(water),
	}
}
func currentValue(raw string) string {
	for _, v := range strings.Fields(raw) {
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			return strings.Trim(v, "[]")
		}
	}
	return raw
}
func (t *memTx) setValue(path, value string) error {
	old := currentValue(t.read(path))
	if old == "" {
		return fmt.Errorf("missing kernel value %s", path)
	}
	if path == zswap && old == "1" {
		old = "Y"
	}
	if path == zswap && old == "0" {
		old = "N"
	}
	if _, ok := t.state.Original[path]; !ok {
		t.state.Original[path] = old
	}
	if old == value {
		return nil
	}
	if e := t.write(path, value); e != nil {
		return e
	}
	t.deferUndo(func() error { return t.write(path, old) })
	return nil
}
func (t *memTx) restoreValue(path string) error {
	if v, ok := t.state.Original[path]; ok {
		if t.exists(path) {
			if e := t.setValue(path, v); e != nil {
				return e
			}
		}
		delete(t.state.Original, path)
	}
	return nil
}
func (t *memTx) files(next map[string]string) error {
	for p, content := range t.state.Files {
		b, e := os.ReadFile(t.path(p))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || string(b) != content && !t.force {
			return fmt.Errorf("managed file changed: %s (review it before remove --force)", p)
		}
		if _, keep := next[p]; !keep {
			if st, e := os.Lstat(t.path(p)); e != nil || !st.Mode().IsRegular() {
				return errors.New("unsafe managed path")
			}

			if e = os.Remove(t.path(p)); e != nil {
				return e
			}
			t.deferUndo(func() error { return config.WriteAtomic(t.path(p), b, 0644) })
			if dir := filepath.Dir(t.path(p)); strings.HasSuffix(dir, ".service.d") {
				t.cleanup = append(t.cleanup, func() error {
					e := os.Remove(dir)
					if os.IsNotExist(e) || errors.Is(e, syscall.ENOTEMPTY) {
						return nil
					}
					return e
				})
			}
		}
	}
	for p, content := range next {
		path := t.path(p)
		prior, managed := t.state.Files[p]
		exists := t.exists(p)
		if exists {
			st, e := os.Lstat(path)
			if !managed || e != nil || !st.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite %s", p)
			}
			if prior == content {
				continue
			}
		}
		if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
			return e
		}
		if e := config.WriteAtomic(path, []byte(content), 0644); e != nil {
			return e
		}
		t.deferUndo(func() error {
			if exists {
				return config.WriteAtomic(path, []byte(prior), 0644)
			}
			return os.Remove(path)
		})
	}
	t.state.Files = next
	return nil
}
func (t *memTx) kernel(r MemoryReport, next map[string]string) error {
	var sys, thp strings.Builder
	for _, key := range []string{"dirty_bytes", "dirty_background_bytes"} {
		path := "/proc/sys/vm/" + key
		if v := t.read(path); number(v) > 0 {
			if _, ok := t.state.Original[path]; !ok {
				t.state.Original[path] = v
			}
			t.deferUndo(func() error { return t.write(path, v) })
		}
	}
	sys.WriteString("vm.dirty_bytes = 0\nvm.dirty_background_bytes = 0\n")
	for k, v := range memValues(r.RAM, r.Plan) {
		if e := t.setValue("/proc/sys/vm/"+k, v); e != nil {
			return e
		}
		fmt.Fprintf(&sys, "vm.%s = %s\n", k, v)
	}
	for _, item := range []struct{ k, v string }{{"enabled", "madvise"}, {"defrag", "defer+madvise"}} {
		path := thpDir + item.k
		if !t.exists(path) {
			continue
		}
		if item.k == "defrag" {
			choices := strings.Fields(strings.NewReplacer("[", "", "]", "").Replace(t.read(path)))
			item.v = ""
			for _, candidate := range []string{"defer+madvise", "madvise", "defer", "never"} {
				if slices.Contains(choices, candidate) {
					item.v = candidate
					break
				}
			}
			if item.v == "" {
				continue
			}
		}
		if e := t.setValue(path, item.v); e != nil {
			return e
		}
		fmt.Fprintf(&thp, "w %s - - - - %s\n", path, item.v)
	}
	lines := strings.Split(strings.TrimSpace(sys.String()), "\n")
	slices.Sort(lines)
	next[sysDrop] = strings.Join(lines, "\n") + "\n"
	if r.Systemd && thp.Len() > 0 {
		next[thpDrop] = thp.String()
	}
	return nil
}

var oomUnits = map[string]int{"ssh": -900, "sshd": -900, "adam-xray": -500, "xray": -500, "snell": -500, "adam-realm": -500, "realm": -500, "nowhere": -500, "adam-caddy": -300, "caddy": -300, "adam-cloudflared": -300, "cloudflared": -300}

func (t *memTx) oom(next map[string]string) error {
	units := maps.Clone(oomUnits)
	if t.exists(unitDir + "snell-port@.service") {
		next[oomDrop("snell-port@")] = "[Service]\nOOMScoreAdjust=-500\n"
	}
	// Socket activation spawns the service. Socket units themselves have no
	// MainPID and do not support [Service] OOMScoreAdjust.
	if out, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=Triggers", "--value", "ssh.socket"); e == nil {
		for _, name := range strings.Fields(out) {
			if strings.HasSuffix(name, ".service") && filepath.Base(name) == name {
				units[strings.TrimSuffix(name, ".service")] = -900
			}
		}
	}
	out, _ := t.ops.Run(t.ctx, "systemctl", "list-units", "--all", "--no-legend", "--plain", "snell-port@*.service")
	for _, name := range strings.Fields(out) {
		if validSnellInstance(name) {
			units[strings.TrimSuffix(name, ".service")] = -500
		}
	}
	seen := map[string]bool{}
	for unit, score := range units {
		out, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=LoadState", "--value", unit+".service")
		if e != nil || out != "loaded" {
			continue
		}
		id, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=Id", "--value", unit+".service")
		if e != nil || !strings.HasSuffix(id, ".service") || filepath.Base(id) != id || seen[id] {
			continue
		}
		seen[id] = true
		unit = strings.TrimSuffix(id, ".service")
		if _, ok := t.state.UnitScores[unit]; !ok {
			before, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=OOMScoreAdjust", "--value", unit+".service")
			if _, err := strconv.Atoi(before); e != nil || err != nil {
				continue
			}
			t.state.UnitScores[unit] = before
		}
		next[oomDrop(unit)] = fmt.Sprintf("[Service]\nOOMScoreAdjust=%d\n", score)
		pid, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=MainPID", "--value", unit+".service")
		if e != nil || number(pid) <= 1 {
			continue
		}
		key := t.processKey(pid)
		if key == "" {
			continue
		}
		path := "/proc/" + pid + "/oom_score_adj"
		old := t.read(path)
		if old == "" {
			continue
		}
		if _, saved := t.state.Scores[key]; !saved && old != strconv.Itoa(score) {
			t.state.Scores[key] = old
		}
		if old == strconv.Itoa(score) {
			continue
		}
		if e = t.write(path, strconv.Itoa(score)); e != nil {
			return e
		}
		t.deferUndo(func() error {
			if key == t.processKey(pid) {
				return t.write(path, old)
			}
			return nil
		})
	}
	return nil
}
func (m Memory) processKey(pid string) string {
	stat := m.read("/proc/" + pid + "/stat")
	fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(fields) < 20 {
		return ""
	}
	return pid + ":" + fields[19] + ":" + m.read("/proc/sys/kernel/random/boot_id")
}
func (t *memTx) restoreScores() error {
	// A service may have acquired a new MainPID since apply. Only undo
	// inherited scores still matching our drop-in, never reuse an old PID alone.
	for unit, score := range t.state.UnitScores {
		pid, e := t.ops.Run(t.ctx, "systemctl", "show", "--property=MainPID", "--value", unit+".service")
		if e != nil || number(pid) <= 1 || t.read("/proc/"+pid+"/oom_score_adj") != t.state.targetScore(unit) {
			continue
		}
		key := t.processKey(pid)
		if _, known := t.state.Scores[key]; !known && key != "" {
			t.state.Scores[key] = score
		}
	}
	for key, v := range t.state.Scores {
		pid, _, _ := strings.Cut(key, ":")
		if t.processKey(pid) != key {
			continue
		}
		path := "/proc/" + pid + "/oom_score_adj"
		prior := t.read(path)
		if e := t.write(path, v); e != nil {
			return e
		}
		t.deferUndo(func() error {
			if key == t.processKey(pid) {
				return t.write(path, prior)
			}
			return nil
		})
	}
	return nil
}
func (t *memTx) early(ram int) (string, error) {
	binary := "/usr/bin/earlyoom"
	if !t.exists(binary) {
		return "", errors.New("--with-earlyoom requires an existing /usr/bin/earlyoom")
	}
	if t.run("systemctl", "is-active", "--quiet", "earlyoom.service") == nil || t.run("systemctl", "is-enabled", "--quiet", "earlyoom.service") == nil {
		return "", errors.New("earlyoom already managed externally")
	}
	thresholds := "-m 5,2 -s 5,2"
	if ram < 900 {
		thresholds = "-M 32768,16384 -S 65536,32768"
	}
	return fmt.Sprintf(`[Unit]
Description=Adam optional low memory guard
[Service]
ExecStart=%s %s --avoid '^(adam-core|snell|systemd|sshd|sshd-session|xray|snell-server|realm|nowhere|caddy|cloudflared)$'
Restart=on-failure
[Install]
WantedBy=multi-user.target
`, binary, thresholds), nil
}

func validSnellInstance(name string) bool {
	if !strings.HasPrefix(name, "snell-port@") || !strings.HasSuffix(name, ".service") {
		return false
	}
	n, e := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "snell-port@"), ".service"), 10, 16)
	return e == nil && n > 0
}
func oomDrop(unit string) string {
	if validSnellInstance(unit + ".service") {
		unit = "snell-port@"
	}
	return unitDir + unit + ".service.d/99-adam-memory.conf"
}
func (s *memoryState) targetScore(unit string) string {
	body := s.Files[unitDir+unit+".service.d/99-adam-memory.conf"]
	if body == "" {
		body = s.Files[oomDrop(unit)]
	}
	_, v, _ := strings.Cut(body, "OOMScoreAdjust=")
	return strings.TrimSpace(v)
}
