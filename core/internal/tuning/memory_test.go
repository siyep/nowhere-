package tuning

import (
	"context"
	"encoding/json"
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
	modprobeOutput    string
	moduleLoads       int
	free              int64
	allocErr, once    error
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
		fmt.Fprintf(&b, "%s %s %d %d %d\n", path, v.Kind, v.Size, v.Used, v.Priority)
	}
	f.put("/proc/swaps", b.String())
}
func (f *memFake) Run(_ context.Context, cmd string, args ...string) (string, error) {
	line := cmd + " " + strings.Join(args, " ")
	if cmd == "modprobe" && line != "modprobe -n -v zram" {
		f.moduleLoads++
	}
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return "", syscall.ENOSPC
	}
	last := args[len(args)-1]
	if cmd == "systemctl" {
		switch args[0] {
		case "list-units":
			return "", nil
		case "show":
			if args[1] == "--property=Id" {
				return last, nil
			}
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
	case "modprobe":
		return f.modprobeOutput, nil
	case "btrfs":
		return f.profile, nil
	case "swapon":
		if f.once != nil {
			e := f.once
			f.once = nil
			return "", e
		}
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
		zdev: "", "/proc/sys/vm/dirty_bytes": "0", "/proc/sys/vm/dirty_background_bytes": "0", "/proc/meminfo": "MemTotal: 1048576 kB\nMemAvailable: 400000 kB\n", "/proc/self/status": "CapEff: 00200000",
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
		r := MemoryReport{RAM: tc.ram, Systemd: true, Admin: true, ZramSupported: true}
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
	if e != nil || r.Current.Algorithm != "zstd" || r.Current.Swappiness != 60 || len(r.Checks) < 14 {
		t.Fatal(e, r)
	}
	for k, v := range r.Checks {
		if v != "ok" && v != "off" {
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
	v := f.swaps[swapPath]
	v.Used = 1
	f.swaps[swapPath] = v
	f.refresh()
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
	f.put("/run/reboot-required.pkgs", "linux-image-6.9")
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
	if selectAlgorithm("[lzo-rle] lz4", "auto") != "lz4" || selectAlgorithm("[lzo-rle]", "auto") != "lzo-rle" || selectAlgorithm("[lzo]", "auto") != "lzo" {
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

func TestMemoryExistingCapacity(t *testing.T) {
	f := memoryFixture(t)
	f.swaps["/dev/sda2"] = swapEntry{Kind: "partition", Size: 512 * 1024}
	for _, n := range []int{0, 512} {
		f.swaps["/swapfile"] = swapEntry{Kind: "file", Size: int64(n * 1024)}
		f.refresh()
		o := recommended()
		r, e := f.m.Change(t.Context(), "apply", o, true)
		if e != nil || r.Plan.Swap != 512-n || len(r.Swaps) != 2 {
			t.Fatal(r, e)
		}
		o.Preset = "custom"
		o.SwapMB = 768
		if r, e = f.m.Change(t.Context(), "apply", o, true); e != nil || r.Plan.Swap != 768 {
			t.Fatal(r, e)
		}
	}
	if diskLimit(1800, 20000, 10000) != 2048 || memValues(900, MemoryPlan{})["watermark_scale_factor"] != "50" {
		t.Fatal("RAM reserve")
	}
}
func TestMemoryContainerBlock(t *testing.T) {
	for _, virt := range []string{"docker", "lxc", "podman", "nspawn", "openvz", "vz-marker"} {
		f := memoryFixture(t)
		if virt == "vz-marker" {
			f.put("/proc/vz/status", "")
		} else {
			f.put("/run/systemd/container", virt)
		}
		r, e := f.m.Change(t.Context(), "apply", recommended(), false)
		if e == nil || !r.Admin || !r.Container || len(f.log) != 0 || f.m.exists(memState) {
			t.Fatal(virt, r, e, f.log)
		}
	}
}
func TestMemoryZramPreflight(t *testing.T) {
	for _, mode := range []string{"unsupported", "allocated", "generator"} {
		f := memoryFixture(t)
		switch mode {
		case "unsupported":
			if e := os.RemoveAll(f.m.path(zsys)); e != nil {
				t.Fatal(e)
			}
			f.fail = "mod"
		case "allocated":
			f.put(zsys+"disksize", "1024")
		case "generator":
			f.enabled["systemd-zram-setup@zram0.service"] = true
		}
		if mode != "unsupported" {
			if r, e := f.m.Status(); e != nil || r.ZramReason != "device_busy" || !slices.Contains(r.Warnings, "device_busy") {
				t.Fatal(mode, e, r)
			}
		}
		o := recommended()
		if r, e := f.m.Change(t.Context(), "apply", o, false); e != nil || r.Current.Swappiness != 10 || r.Current.Zram != 0 || !slices.Contains(r.Warnings, "zram_unavailable") {
			t.Fatal(mode, e, r)
		}
		o.ExplicitZram = true
		if _, e := f.m.Change(t.Context(), "apply", o, true); e == nil {
			t.Fatal(mode)
		}
		o.ExplicitZram = false
		o.Preset = "zram"
		if _, e := f.m.Change(t.Context(), "apply", o, true); e == nil {
			t.Fatal(mode)
		}
	}
}
func TestMemorySwaponRetry(t *testing.T) {
	if _, e := (linuxMemory{}).Run(t.Context(), "cat", "/nonexistent-adam-stderr-test"); e == nil || !strings.Contains(e.Error(), "nonexistent-adam-stderr-test") {
		t.Fatal(e)
	}
	for _, failure := range []error{syscall.EINVAL, errors.New("swapon: skipping - it appears to have holes")} {
		f := memoryFixture(t)
		tx := memTx{Memory: f.m, ctx: t.Context()}
		if e := tx.allocate(swapPath, "ext4", 1); e != nil {
			t.Fatal(e)
		}
		f.once = failure
		if e := tx.formatSwap(swapPath, 10, 1); e != nil || strings.Count(strings.Join(f.log, "\n"), "mkswap ") != 2 {
			t.Fatal(e, f.log)
		}
		if e := f.m.removeInactive(swapPath); !errors.Is(e, syscall.EBUSY) {
			t.Fatal(e)
		}
	}
	f := memoryFixture(t)
	tx := memTx{Memory: f.m, ctx: t.Context()}
	f.allocErr = syscall.ENOSPC
	if e := tx.finish(tx.allocate(swapPath, "xfs", 1)); !errors.Is(e, syscall.ENOSPC) || f.m.exists(swapPath) {
		t.Fatal(e)
	}
}
func TestMemoryBootAndUninstall(t *testing.T) {
	f := memoryFixture(t)
	ctx := t.Context()
	f.put("/run/reboot-required.pkgs", "libc6")
	f.put(zswap, "1")
	f.put(thpDir+"defrag", "[always] madvise never")
	if r, e := f.m.Change(ctx, "apply", recommended(), false); e != nil || r.Pending || r.Current.Zram == 0 || f.m.read(thpDir+"defrag") != "madvise" {
		t.Fatal(r, e)
	}
	if e := f.m.ZramUnit(ctx, false); e != nil || f.m.read(zswap) != "Y" {
		t.Fatal(e)
	}
	f.put(zsys+"comp_algorithm", "[lzo] lz4")
	f.put("/proc/meminfo", "MemTotal: 995000 kB\nMemAvailable: 400000 kB\n")
	if e := f.m.ZramUnit(ctx, true); e != nil {
		t.Fatal(e)
	}
	if r, e := f.m.Status(); e != nil || r.Current.Algorithm != "lz4" || r.Checks["sysctl"] != "ok" {
		t.Fatal(r, e)
	}
	if e := f.m.RemoveForUninstall(ctx); e != nil || f.m.exists(memState) || f.m.exists(unitDir+zunit) || f.m.exists(unitDir+"ssh.service.d") {
		t.Fatal(e, f.log)
	}
	f.put(unitDir+zunit, zservice)
	if e := f.m.RemoveForUninstall(ctx); e != nil || f.m.exists(unitDir+zunit) {
		t.Fatal(e)
	}
}
func TestMemoryRollbackAndForce(t *testing.T) {
	f := memoryFixture(t)
	ctx := t.Context()
	o := recommended()
	f.put(swapPath+".bridge", "stale")
	f.put(swapPath+".rollback", "stale")
	if _, e := f.m.Change(ctx, "apply", o, false); e != nil || f.m.exists(swapPath+".bridge") || f.m.exists(swapPath+".rollback") {
		t.Fatal(e)
	}
	f.free = 512
	o.SwapMB = 512
	if _, e := f.m.Change(ctx, "resize", o, false); e != nil || strings.Contains(strings.Join(f.log, " "), "bridge") {
		t.Fatal(e, f.log)
	}
	f.put(sysDrop, "edited")
	f.log = nil
	if _, e := f.m.Change(ctx, "remove", o, false); e == nil || !f.enabled[zunit] || slices.Contains(f.log, "systemctl enable --now "+zunit) || f.swaps[zdev].Priority != 100 {
		t.Fatal(e, f.log)
	}
	o.Force = true
	if _, e := f.m.Change(ctx, "remove", o, false); e != nil || f.m.exists(sysDrop) {
		t.Fatal(e, f.log)
	}
}

func TestMemoryShrinkReserve(t *testing.T) {
	for _, bridge := range []bool{false, true} {
		f := memoryFixture(t)
		o := recommended()
		if _, e := f.m.Change(t.Context(), "apply", o, false); e != nil {
			t.Fatal(e)
		}
		f.free = 511
		if bridge {
			f.free = 767
			v := f.swaps[swapPath]
			v.Used = 1
			f.swaps[swapPath] = v
			f.refresh()
		}
		o.SwapMB = 512
		f.log = nil
		for _, dry := range []bool{true, false} {
			if _, e := f.m.Change(t.Context(), "resize", o, dry); e == nil || len(f.log) > 0 {
				t.Fatal(bridge, dry, e, f.log)
			}
		}
		f.free++
		f.put("/etc/fstab", "# lost swap entry\n")
		if _, e := f.m.Change(t.Context(), "resize", o, false); e != nil || !strings.Contains(f.m.read("/etc/fstab"), swapLine) {
			t.Fatal(bridge, e)
		}
	}
}

func TestMemoryUninstallCleanup(t *testing.T) {
	for _, scenario := range []string{"edited", "corrupt", "unsafe"} {
		t.Run(scenario, func(t *testing.T) {
			f := memoryFixture(t)
			f.put("/usr/bin/earlyoom", "fixture")
			f.put(unitDir+"snell-port@.service", "fixture")
			o := recommended()
			o.Early = true
			if _, e := f.m.Change(t.Context(), "apply", o, false); e != nil {
				t.Fatal(e)
			}
			template := unitDir + "snell-port@.service.d/99-adam-memory.conf"
			if !strings.Contains(f.m.read(template), "OOMScoreAdjust=-500") || oomDrop("snell-port@1234") != template {
				t.Fatal("missing template protection")
			}
			switch scenario {
			case "edited":
				f.put(sysDrop, "edited by user")
			case "corrupt":
				f.put(memState, "invalid")
			case "unsafe":
				v := f.swaps[swapPath]
				v.Used = 360000
				f.swaps[swapPath] = v
				f.refresh()
			}
			e := f.m.RemoveForUninstall(t.Context())
			if f.enabled[zunit] || f.enabled[earlyUnit] || f.m.exists(unitDir+zunit) || f.m.exists(unitDir+earlyUnit) {
				t.Fatal(e, f.log)
			}
			if scenario == "edited" {
				if e != nil || f.m.exists(sysDrop) || f.m.exists(memState) || f.m.exists(template) {
					t.Fatal(e, f.log)
				}
			} else if e == nil || !f.m.exists(swapPath) || f.swaps[swapPath].Priority != 10 {
				t.Fatal("need warning, keep active file", e)
			}
		})
	}
}

func TestMemorySwapPermissions(t *testing.T) {
	f := memoryFixture(t)
	if _, e := f.m.Change(t.Context(), "apply", recommended(), false); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(f.m.path(swapPath), 0644); e != nil {
		t.Fatal(e)
	}
	if r, e := f.m.Status(); e != nil || r.Checks["swapfile"] != "drift" {
		t.Fatal(r, e)
	}
}

func TestMemoryKernelPending(t *testing.T) {
	const xanmod = "7.3.8-x64v3-xanmod1"
	const generic = "7.0.0-48-generic"
	for _, tc := range []struct {
		name, running, target, packages string
		pending                         bool
	}{
		{"XanMod with distro symlink", xanmod, generic, "libc6", false},
		{"newer generic ABI", generic, "7.0.0-100-generic", "", true},
		{"package signal overrides flavor", xanmod, generic, "libc6\nlinux-image-7.0.0-48-generic\n", true},
		{"older generic ABI", generic, "7.0.0-9-generic", "", false},
		{"same kernel", generic, generic, "", false},
		{"newer other flavor", generic, "7.3.0-50-lowlatency", "", false},
		{"newer XanMod", xanmod, "7.3.9-x64v3-xanmod1", "", true},
		{"XanMod revision", xanmod, "7.3.8-x64v3-xanmod2", "", true},
		{"XanMod without arch", "7.3.8-xanmod1", "7.3.9-xanmod2", "", true},
		{"numeric revision", "7.3.8-xanmod9", "7.3.8-xanmod10", "", true},
		{"older revision", "7.3.8-xanmod10", "7.3.8-xanmod9", "", false},
		{"other arch", xanmod, "7.3.8-x64v4-xanmod2", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := memoryFixture(t)
			f.put("/proc/sys/kernel/osrelease", tc.running+"\n")
			if tc.packages != "" {
				f.put("/run/reboot-required.pkgs", tc.packages)
			}
			image := "vmlinuz-" + tc.target
			f.put("/boot/"+image, "")
			for _, link := range []string{"/vmlinuz", "/boot/vmlinuz"} {
				target := image
				if link == "/vmlinuz" {
					target = "boot/" + image
				}
				if err := os.Symlink(target, f.m.path(link)); err != nil {
					t.Fatal(err)
				}
				r, err := f.m.Change(t.Context(), "apply", recommended(), true)
				if err != nil || r.Pending != tc.pending || slices.Contains(r.Warnings, "reboot_first") != tc.pending || (r.Plan.Zram == 0) != tc.pending || r.Plan.Swap != 1024 {
					t.Fatalf("%s: %+v, %v", link, r, err)
				}
				if err := os.Remove(f.m.path(link)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestMemoryKernelZramAvailability(t *testing.T) {
	for _, tc := range []struct{ name, release, kind, reason string }{
		{"XanMod", "7.3.8-x64v3-xanmod1", "xanmod", "ready"},
		{"generic", "7.0.0-48-generic", "generic", "ready"},
		{"custom", "6.12.9-custom", "other", "ready"},
		{"missing module", "7.3.8-x64v3-xanmod1", "xanmod", "module_unavailable"},
		{"disabled config", "7.0.0-48-generic", "generic", "module_unavailable"},
		{"load rejected", "6.12.9-custom", "other", "module_load_failed"},
		{"blacklisted", "6.12.9-custom", "other", "module_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := memoryFixture(t)
			f.put("/proc/sys/kernel/osrelease", tc.release)
			if tc.reason != "ready" {
				if e := os.RemoveAll(f.m.path(zsys)); e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(f.m.path(zdev)); e != nil {
					t.Fatal(e)
				}
				switch tc.name {
				case "missing module":
					f.fail = "modprobe"
				case "disabled config":
					f.put("/boot/config-"+tc.release, "# CONFIG_ZRAM is not set\n")
				case "blacklisted":
					f.modprobeOutput = "install /bin/false"
				case "load rejected":
					f.fail = "modprobe zram"
				}
			}
			status, err := f.m.Status()
			if err != nil {
				t.Fatal(err)
			}
			if f.moduleLoads != 0 {
				t.Fatal("status attempted to load zram")
			}
			if tc.reason == "module_unavailable" && !slices.Contains(status.Warnings, tc.reason) {
				t.Fatal(status.Warnings)
			}
			if tc.name == "blacklisted" && !slices.Contains(f.log, "modprobe -n -v zram") {
				t.Fatal(f.log)
			}
			data, err := json.Marshal(status)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err = json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if fields["kernel_type"] != tc.kind || fields["zram_available"] != (tc.reason != "module_unavailable") || fields["zram_reason"] != status.ZramReason {
				t.Fatal(string(data))
			}
			if tc.reason != "ready" {
				for _, preset := range []bool{true, false} {
					o := recommended()
					if preset {
						o.Preset = "zram"
					} else {
						o.ExplicitZram = true
					}
					if _, err := f.m.Change(t.Context(), "apply", o, false); err == nil || f.m.exists(memState) || f.m.exists(swapPath) {
						t.Fatal("explicit zram request must fail without applying disk settings", preset, err)
					}
				}
			}
			r, err := f.m.Change(t.Context(), "apply", recommended(), false)
			if err != nil || r.ZramReason != tc.reason || r.Current.Swap != 1024 || r.ZramAvailable != (tc.reason == "ready") {
				t.Fatal(r, err)
			}
			if tc.reason == "ready" {
				if r.Current.Zram != 512 || r.Current.Swappiness != 60 {
					t.Fatal(r)
				}
			} else if r.Current.Zram != 0 || r.Current.Swappiness != 10 || !slices.Contains(r.Warnings, tc.reason) || f.enabled[zunit] {
				t.Fatal(r)
			}
		})
	}
}

func TestMemoryXanModReapplyPreservesDisk(t *testing.T) {
	f := memoryFixture(t)
	f.put("/proc/sys/kernel/osrelease", "7.3.8-x64v3-xanmod1")
	f.put("/boot/vmlinuz-7.0.0-48-generic", "")
	if err := os.Symlink("vmlinuz-7.0.0-48-generic", f.m.path("/boot/vmlinuz")); err != nil {
		t.Fatal(err)
	}
	disk := recommended()
	disk.Preset = "disk"
	if _, err := f.m.Change(t.Context(), "apply", disk, false); err != nil {
		t.Fatal(err)
	}
	before, err := f.m.inode(swapPath)
	if err != nil {
		t.Fatal(err)
	}
	f.log = nil
	r, err := f.m.Change(t.Context(), "apply", recommended(), false)
	if err != nil || r.Pending || r.Current.Zram != 512 || r.Current.Swappiness != 60 || !f.enabled[zunit] {
		t.Fatal(r, err)
	}
	if after, err := f.m.inode(swapPath); err != nil || before != after || slices.Contains(f.log, "swapoff "+swapPath) {
		t.Fatal(err, f.log)
	}
}
