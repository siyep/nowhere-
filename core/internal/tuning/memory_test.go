package tuning

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

type memFake struct {
	m                 Memory
	fs, profile, fail string
	free              int64
	allocErr          error
	log               []string
	enabled           map[string]bool
	swaps             map[string]swapEntry
}

func (f *memFake) put(path, text string) {
	p := f.m.path(path)
	if e := os.MkdirAll(filepath.Dir(p), 0755); e != nil {
		panic(e)
	}
	if e := os.WriteFile(p, []byte(text), 0600); e != nil {
		panic(e)
	}
}
func (f *memFake) refresh() {
	var b strings.Builder
	for path, v := range f.swaps {
		fmt.Fprintf(&b, "%s %s 1024 %d %d\n", path, v.Kind, v.Used, v.Priority)
	}
	f.put("/proc/swaps", b.String())
}
func (f *memFake) Run(_ context.Context, cmd string, args ...string) (string, error) {
	line := cmd + " " + strings.Join(args, " ")
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return "", syscall.ENOSPC
	}
	last := args[len(args)-1]
	if cmd == "systemctl" {
		switch args[0] {
		case "show":
			if last != "ssh.service" {
				return "not-found", nil
			}
			if args[1] == "--property=OOMScoreAdjust" {
				return "0", nil
			}
			if args[1] == "--property=MainPID" {
				return "123", nil
			}
			return "loaded", nil
		case "is-enabled", "is-active":
			if f.enabled[last] {
				return "", nil
			}
			return "", os.ErrNotExist
		case "enable":
			f.enabled[last] = true
		case "disable":
			delete(f.enabled, last)
		}
	}
	f.log = append(f.log, line)
	switch cmd {
	case "btrfs":
		return f.profile, nil
	case "swapon":
		if _, ok := f.swaps[last]; ok {
			return "", syscall.EBUSY
		}
		pri := -2
		if len(args) == 3 {
			pri, _ = strconv.Atoi(args[1])
		}
		f.swaps[last] = swapEntry{Priority: pri, Kind: "file"}
		f.refresh()
	case "swapoff":
		delete(f.swaps, last)
		f.refresh()
	}
	return "", nil
}
func (f *memFake) Allocate(file *os.File, n int64) error {
	if f.allocErr != nil {
		return f.allocErr
	}
	return file.Truncate(n)
}
func (f *memFake) Space(string) (int64, int64, string, error) { return 20000, f.free, f.fs, nil }
func (f *memFake) Write(p, v string) error {
	path := strings.TrimPrefix(p, f.m.root)
	if f.fail == path {
		return syscall.ENOSPC
	}
	f.log = append(f.log, path+"="+v)
	if path == zsys+"reset" {
		f.put(zsys+"disksize", "0")
	}
	if path == zsys+"comp_algorithm" {
		v = "[" + v + "]"
	}
	f.put(path, v)
	return nil
}
func memoryFixture(t *testing.T) *memFake {
	t.Helper()
	f := &memFake{fs: "ext4", free: 10000, enabled: map[string]bool{}, swaps: map[string]swapEntry{"/dev/sda2": {Kind: "partition", Priority: -2}, "/swapfile": {Kind: "file", Priority: 2}}}
	f.m = Memory{t.TempDir(), f}
	f.refresh()
	for p, v := range map[string]string{
		"/proc/meminfo": "MemTotal: 1048576 kB\nMemAvailable: 400000 kB\n", "/proc/self/status": "CapEff: 00200000",
		"/etc/fstab": "/dev/sda2 none swap sw 0 0\n/swapfile none swap sw 0 0\n", "/swapfile": "cloud",
		"/run/systemd/system/unit": "", zsys + "disksize": "0", zsys + "comp_algorithm": "[lzo-rle] lz4 zstd", zswap: "Y",
		thpDir + "enabled": "[always] madvise never", thpDir + "defrag": "[always] defer+madvise",
		"/proc/123/stat": "123 (sshd) S " + strings.Repeat("0 ", 20), "/proc/123/oom_score_adj": "-100",
	} {
		f.put(p, v)
	}
	for k := range memValues(1024, MemoryPlan{}) {
		f.put("/proc/sys/vm/"+k, "7")
	}
	return f
}
func recommended() MemoryOptions {
	return MemoryOptions{Preset: "recommended", SwapMB: -1, ZramPct: 50, Algorithm: "auto", Swappiness: -1}
}
func TestMemorySizing(t *testing.T) {
	for _, tc := range []struct {
		ram         int
		total, free int64
		want        int
	}{
		{512, 20000, 10000, 1024}, {1024, 20000, 10000, 1024}, {2048, 20000, 10000, 2048}, {4096, 6000, 2300, 512}, {4096, 20000, 3300, 256}, {512, 20000, 3200, 0}, {512, 3000, 1250, 0},
	} {
		if v := diskLimit(tc.ram, tc.total, tc.free); v != tc.want {
			t.Fatal(tc, v)
		}
	}
	f := memoryFixture(t)
	for _, tc := range []struct {
		ram, z       int
		floor, water string
	}{{256, 256, "16384", "20"}, {1024, 512, "20971", "50"}, {8192, 2048, "65536", "50"}} {
		r := MemoryReport{RAM: tc.ram, Systemd: true, Admin: true}
		if e := f.m.plan(&memoryState{}, &r, recommended(), "ext4"); e != nil || r.Plan.Zram != tc.z {
			t.Fatal(e, r)
		}
		v := memValues(tc.ram, r.Plan)
		if v["min_free_kbytes"] != tc.floor || v["watermark_scale_factor"] != tc.water || v["page-cluster"] != "0" {
			t.Fatal(v)
		}
	}
}
func TestMemoryApplyResizeRemove(t *testing.T) {
	f := memoryFixture(t)
	ctx := context.Background()
	o := recommended()
	original := f.m.read("/etc/fstab")
	r, e := f.m.Change(ctx, "apply", o, false)
	if e != nil || r.Current.Algorithm != "zstd" || r.Current.Swappiness != 60 || len(r.Checks) != 7 {
		t.Fatal(e, r)
	}
	for k, v := range r.Checks {
		if v != "ok" {
			t.Fatal(k, v)
		}
	}
	if f.m.read(zswap) != "N" || f.m.read("/proc/123/oom_score_adj") != "-900" || !strings.Contains(f.m.read("/etc/fstab"), marker) || !f.enabled[zunit] {
		t.Fatal(f.log)
	}
	for _, p := range []string{swapPath, memState} {
		if st, e := os.Stat(f.m.path(p)); e != nil || st.Mode().Perm() != 0600 {
			t.Fatal(p, e)
		}
	}
	f.log = nil
	if _, e = f.m.Change(ctx, "apply", o, false); e != nil || len(f.log) > 0 {
		t.Fatal(e, f.log)
	}
	o.SwapMB = 512
	if _, e = f.m.Change(ctx, "resize", o, false); e != nil {
		t.Fatal(e)
	}
	if slices.Index(f.log, "swapon -p 9 /swapfile.adam.bridge") < 0 || slices.Index(f.log, "swapon -p 9 /swapfile.adam.bridge") > slices.Index(f.log, "swapoff /swapfile.adam") {
		t.Fatal(f.log)
	}
	if f.m.exists(swapPath+".bridge") || f.m.exists(swapPath+".rollback") {
		t.Fatal("resize residue")
	}
	for range 2 {
		if _, e = f.m.Change(ctx, "remove", o, false); e != nil {
			t.Fatal(e)
		}
	}
	if f.m.read("/etc/fstab") != original || f.m.read("/swapfile") != "cloud" || len(f.swaps) != 2 || f.m.exists(swapPath) || f.m.exists(memState) || f.m.exists(sysDrop) || f.m.exists(thpDrop) || f.m.read(zswap) != "Y" || f.m.read("/proc/123/oom_score_adj") != "-100" || f.m.read("/proc/sys/vm/swappiness") != "7" || len(f.enabled) != 0 {
		t.Fatal(f.log)
	}
}
func TestMemoryRollback(t *testing.T) {
	for _, fail := range []string{"findmnt", "mkswap /dev/zram0", "swapon -p 100", "systemctl daemon-reload", "systemctl enable", thpDir + "enabled", "/proc/sys/vm/dirty_ratio"} {
		t.Run(filepath.Base(fail), func(t *testing.T) {
			f := memoryFixture(t)
			f.fail = fail
			orig := f.m.read("/etc/fstab")
			if _, e := f.m.Change(context.Background(), "apply", recommended(), false); !errors.Is(e, syscall.ENOSPC) {
				t.Fatal(e)
			}
			if f.m.exists(swapPath) || f.m.exists(memState) || len(f.swaps) != 2 || f.m.read(zswap) != "Y" || f.m.read("/etc/fstab") != orig || f.m.read("/proc/sys/vm/swappiness") != "7" || f.m.exists(sysDrop) {
				t.Fatal(f.log)
			}
		})
	}
}
func TestMemoryConstraints(t *testing.T) {
	ctx := context.Background()
	o := recommended()
	f := memoryFixture(t)
	f.put("/proc/self/status", "CapEff: 0")
	if _, e := f.m.Change(ctx, "apply", o, false); e == nil || len(f.log) != 0 {
		t.Fatal(e, f.log)
	}
	f = memoryFixture(t)
	f.put("/run/reboot-required", "")
	if r, e := f.m.Change(ctx, "apply", o, true); e != nil || !slices.Contains(r.Warnings, "reboot_first") || r.Plan.Zram != 0 || r.Plan.Swappiness != 10 {
		t.Fatal(r, e)
	}
	f = memoryFixture(t)
	f.free = 3010
	if r, e := f.m.Change(ctx, "apply", o, true); e != nil || r.Plan.Swap != 0 || r.Plan.Zram != 512 {
		t.Fatal(r, e)
	}
	f.free = 768
	o.SwapMB = 512
	if _, e := f.m.Change(ctx, "apply", o, true); e == nil {
		t.Fatal("reserve bypass")
	}
	f = memoryFixture(t)
	f.put(swapPath, "original")
	o = recommended()
	if r, e := f.m.Change(ctx, "apply", o, false); e != nil || r.Current.Swap != 0 || f.m.read(swapPath) != "original" {
		t.Fatal(e, r)
	}
	o.Replace = true
	if _, e := f.m.Change(ctx, "apply", o, false); e != nil {
		t.Fatal(e)
	}
	f.swaps[swapPath] = swapEntry{Used: 340001, Kind: "file", Priority: 10}
	f.refresh()
	if _, e := f.m.Change(ctx, "remove", o, false); e == nil || !f.m.exists(memState) || f.swaps[zdev].Priority != 100 {
		t.Fatal(e, f.log)
	}
	f.swaps[swapPath] = swapEntry{Kind: "file", Priority: 10}
	f.refresh()
	if _, e := f.m.Change(ctx, "remove", o, false); e != nil || f.m.read(swapPath) != "original" {
		t.Fatal(e)
	}
}
func TestMemoryAllocation(t *testing.T) {
	for _, fs := range []string{"ext4", "xfs", "btrfs"} {
		f := memoryFixture(t)
		f.allocErr = syscall.EOPNOTSUPP
		f.profile = "Data,single: Size:100"
		tx := memTx{Memory: f.m, ctx: context.Background()}
		if e := tx.allocate(swapPath, fs, 1); e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(f.m.path(swapPath))
		if e != nil || len(b) != mib || strings.Trim(string(b), "\x00") != "" {
			t.Fatal(e)
		}
		if fs == "btrfs" && !slices.Contains(f.log, "chattr +C /swapfile.adam") {
			t.Fatal(f.log)
		}
	}
	f := memoryFixture(t)
	f.profile = "Data,RAID1: Size:100"
	tx := memTx{Memory: f.m, ctx: context.Background()}
	if e := tx.finish(tx.allocate(swapPath, "btrfs", 1)); e == nil || f.m.exists(swapPath) {
		t.Fatal(e)
	}
	if selectAlgorithm("[lzo-rle] lz4", "auto") != "lz4" || selectAlgorithm("[lzo-rle]", "auto") != "lzo-rle" || selectAlgorithm("[lzo]", "auto") != "" {
		t.Fatal("algorithm fallback")
	}
}

func TestMemoryNonSystemdAndBackupRotation(t *testing.T) {
	f := memoryFixture(t)
	if e := os.RemoveAll(f.m.path("/run/systemd")); e != nil {
		t.Fatal(e)
	}
	f.put("/etc/fstab", "# no final newline")
	for range 3 {
		r, e := f.m.Change(context.Background(), "apply", recommended(), false)
		if e != nil || r.Current.Zram != 0 || r.Current.Swappiness != 10 || f.m.exists(unitDir+zunit) || f.m.read("/proc/123/oom_score_adj") != "-100" {
			t.Fatal(e, r)
		}
		if _, e = f.m.Change(context.Background(), "remove", recommended(), false); e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(f.m.path("/etc/fstab"))
		if e != nil || string(b) != "# no final newline" {
			t.Fatal(e, string(b))
		}
	}
	backups, _ := filepath.Glob(f.m.path("/var/lib/adam/memory-backups/fstab-*"))
	if len(backups) != 5 {
		t.Fatal(backups)
	}
}
func TestMemoryUnitAndEarlyoom(t *testing.T) {
	f := memoryFixture(t)
	ctx := context.Background()
	o := recommended()
	o.Early = true
	if _, e := f.m.Change(ctx, "apply", o, false); e == nil {
		t.Fatal("earlyoom absent")
	}
	f.put("/usr/bin/earlyoom", "fixture")
	if _, e := f.m.Change(ctx, "apply", o, false); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(f.m.read(unitDir+earlyUnit), "--avoid") || !f.enabled[earlyUnit] {
		t.Fatal(f.log)
	}
	if e := f.m.ZramUnit(ctx, false); e != nil || f.m.read(zswap) != "Y" {
		t.Fatal(e)
	}
	if e := f.m.ZramUnit(ctx, true); e != nil || f.m.read(zswap) != "N" || f.swaps[zdev].Priority != 100 {
		t.Fatal(e)
	}
	f.put("/proc/sys/kernel/random/boot_id", "new-boot")
	if _, e := f.m.Change(ctx, "remove", o, false); e != nil || f.m.read("/proc/123/oom_score_adj") != "0" {
		t.Fatal(e, f.log)
	}
}
