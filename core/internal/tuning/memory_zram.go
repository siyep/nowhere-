package tuning

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const zunit = "adam-zram.service"
const unitDir = "/etc/systemd/system/"
const zservice = `[Unit]
Description=Adam compressed swap
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=multi-user.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/adam-core tune memory _zram-up
ExecStop=/usr/local/bin/adam-core tune memory _down

[Install]
WantedBy=multi-user.target
`

func selectAlgorithm(raw, want string) string {
	available := strings.Fields(strings.NewReplacer("[", "", "]", "").Replace(raw))
	for _, alg := range []string{"zstd", "lz4", "lzo-rle", "lzo"} {
		if (want == "auto" || want == alg) && slices.Contains(available, alg) {
			return alg
		}
	}
	return ""
}
func (t *memTx) ensureZramDevice() error {
	if !t.exists(zsys + "disksize") {
		if e := t.run("modprobe", "zram", "num_devices=1"); e != nil {
			return e
		}
	}
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for !t.exists(zdev) || !t.exists(zsys+"disksize") {
		select {
		case <-t.ctx.Done():
			return t.ctx.Err()
		case <-deadline.C:
			return errors.New("timeout waiting for /dev/zram0")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}
func (t *memTx) startZram(p *MemoryPlan) error {
	if e := t.ensureZramDevice(); e != nil {
		return e
	}
	if t.read(zsys+"disksize") != "0" {
		return errors.New("zram0 in use or inaccessible")
	}
	alg := selectAlgorithm(t.read(zsys+"comp_algorithm"), p.Algorithm)
	if alg == "" && t.boot {
		alg = selectAlgorithm(t.read(zsys+"comp_algorithm"), "auto")
	}
	if alg == "" {
		return errors.New("requested zram compression unavailable")
	}
	p.Algorithm = alg
	if t.exists(zswap) {
		if e := t.setValue(zswap, "N"); e != nil {
			return e
		}
	}
	if e := t.write(zsys+"comp_algorithm", alg); e != nil {
		return e
	}
	t.deferUndo(func() error { return t.write(zsys+"reset", "1") })
	if e := t.write(zsys+"disksize", strconv.FormatInt(int64(p.Zram)*mib, 10)); e != nil {
		return e
	}
	if e := t.run("mkswap", zdev); e != nil {
		return e
	}
	return t.activate(zdev, 100)
}
func (m Memory) ownsZram(p MemoryPlan) bool {
	return p.Zram > 0 && number(m.read(zsys+"disksize")) == int64(p.Zram)*mib && strings.Contains(m.read(zsys+"comp_algorithm"), "["+p.Algorithm+"]")
}
func (t *memTx) zram(p *MemoryPlan) error {
	old := t.state.Plan
	if old.Zram > 0 && number(t.read(zsys+"disksize")) != 0 {
		if !t.ownsZram(old) {
			return errors.New("zram0 ownership mismatch")
		}
		if old.Zram == p.Zram && old.Algorithm == p.Algorithm {
			if t.exists(zswap) {
				if e := t.setValue(zswap, "N"); e != nil {
					return e
				}
			}
			if v, ok := t.swaps()[zdev]; ok && v.Priority == 100 {
				return nil
			}
			if e := t.off(zdev); e != nil {
				return e
			}
			return t.activate(zdev, 100)
		}
		if e := t.off(zdev); e != nil {
			return e
		}
		if e := t.write(zsys+"reset", "1"); e != nil {
			return e
		}
		t.deferUndo(func() error {
			if e := t.write(zsys+"comp_algorithm", old.Algorithm); e != nil {
				return e
			}
			if e := t.write(zsys+"disksize", fmt.Sprint(int64(old.Zram)*mib)); e != nil {
				return e
			}
			return t.run("mkswap", zdev)
		})
	}
	if p.Zram == 0 {
		return t.restoreValue(zswap)
	}
	return t.startZram(p)
}

// The boot unit only touches the device described by the private state.
func (m Memory) ZramUnit(ctx context.Context, up bool) error {
	s, e := m.load()
	if e != nil || s.Plan.Zram == 0 {
		return e
	}
	if m.container() || !m.admin() {
		return errors.New("CAP_SYS_ADMIN required")
	}
	t := memTx{Memory: m, ctx: ctx, state: s, boot: true}
	p := s.Plan
	if !up {
		p.Zram = 0
	}
	if up {
		if _, busy := m.zramProbe(s, true, m.swaps()); busy {
			return errors.New("zram0 managed externally")
		}
	}
	if e = t.zram(&p); e == nil && up {
		s.Plan = p
		e = t.save(false)
	}
	return t.finish(e)
}
