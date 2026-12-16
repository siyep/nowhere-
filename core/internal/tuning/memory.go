package tuning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/service"
	"golang.org/x/sys/unix"
)

const (
	memState = "/var/lib/adam/memory-state.json"
	swapPath = "/swapfile.adam"
	zdev     = "/dev/zram0"
	zsys     = "/sys/block/zram0/"
	zswap    = "/sys/module/zswap/parameters/enabled"
	mib      = 1 << 20
)

// MemSysOps keeps privileged operations outside the planner. Tests use a
// private filesystem tree and implement the kernel operations in memory.
type MemSysOps interface {
	Run(context.Context, string, ...string) (string, error)
	Write(string, string) error
	Allocate(*os.File, int64) error
	Space(string) (total, available int64, fs string, err error)
}
type linuxMemory struct{}

func (linuxMemory) Run(ctx context.Context, cmd string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, cmd, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	b, e := c.Output()
	if e != nil {
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			if detail := strings.TrimSpace(string(exit.Stderr)); detail != "" {
				return strings.TrimSpace(string(b)), fmt.Errorf("%s: %w: %s", cmd, e, detail)
			}
		}
		return strings.TrimSpace(string(b)), fmt.Errorf("%s: %w", cmd, e)
	}
	return strings.TrimSpace(string(b)), nil
}
func (linuxMemory) Write(p, v string) error {
	f, e := os.OpenFile(p, os.O_WRONLY, 0)
	if e != nil {
		return e
	}
	_, e = f.WriteString(v + "\n")
	return errors.Join(e, f.Close())
}
func (linuxMemory) Allocate(f *os.File, size int64) error {
	return unix.Fallocate(int(f.Fd()), 0, 0, size)
}
func (linuxMemory) Space(root string) (int64, int64, string, error) {
	var s unix.Statfs_t
	if e := unix.Statfs(root, &s); e != nil {
		return 0, 0, "", e
	}
	fs := map[uint32]string{unix.EXT4_SUPER_MAGIC: "ext4", unix.XFS_SUPER_MAGIC: "xfs", unix.BTRFS_SUPER_MAGIC: "btrfs"}[uint32(s.Type)]
	return int64(s.Blocks) * int64(s.Bsize) / mib, int64(s.Bavail) * int64(s.Bsize) / mib, fs, nil
}

type Memory struct {
	root string
	ops  MemSysOps
}

func HostMemory() Memory              { return Memory{"/", linuxMemory{}} }
func (m Memory) path(p string) string { return filepath.Join(m.root, p) }
func (m Memory) read(p string) string {
	b, _ := os.ReadFile(m.path(p))
	return strings.TrimSpace(string(b))
}
func (m Memory) exists(p string) bool    { _, e := os.Lstat(m.path(p)); return !os.IsNotExist(e) }
func (m Memory) write(p, v string) error { return m.ops.Write(m.path(p), v) }
func number(s string) int64              { n, _ := strconv.ParseInt(s, 10, 64); return n }
func (m Memory) info() (ram, available int64) {
	for line := range strings.SplitSeq(m.read("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			ram = number(f[1])
		case "MemAvailable:":
			available = number(f[1])
		}
	}
	return
}
func (m Memory) admin() bool {
	for line := range strings.SplitSeq(m.read("/proc/self/status"), "\n") {
		if s, ok := strings.CutPrefix(line, "CapEff:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(s), 16, 64)
			return n&(1<<unix.CAP_SYS_ADMIN) != 0
		}
	}
	return false
}
func kernelType(release string) string {
	switch {
	case strings.Contains(strings.ToLower(release), "xanmod"):
		return "xanmod"
	case strings.HasSuffix(release, "-generic"):
		return "generic"
	case release == "":
		return "unknown"
	default:
		return "other"
	}
}

// Compare the numeric release and optional distro ABI only within the
// same flavor. A distro symlink need not point at the selected boot entry.
func newerKernel(running, target string) bool {
	parse := func(release string) ([]int, string) {
		base, flavor, _ := strings.Cut(release, "-")
		parts := strings.Split(base, ".")
		if len(parts) != 3 {
			return nil, ""
		}
		nums := make([]int, 5)
		for i, p := range parts {
			n, e := strconv.Atoi(p)
			if e != nil || n < 0 {
				return nil, ""
			}
			nums[i] = n
		}
		if abi, tail, ok := strings.Cut(flavor, "-"); ok {
			if n, e := strconv.Atoi(abi); e == nil && n >= 0 {
				nums[3] = n
				flavor = tail
			}
		}
		// Keep the architecture in the flavor, but compare the final
		// XanMod revision numerically (xanmod10 follows xanmod9).
		start := strings.LastIndexByte(flavor, '-') + 1
		if rev, ok := strings.CutPrefix(flavor[start:], "xanmod"); ok {
			if n, err := strconv.ParseUint(rev, 10, 31); err == nil {
				nums[4] = int(n)
				flavor = flavor[:start] + "xanmod"
			}
		}
		return nums, flavor
	}
	a, fa := parse(running)
	b, fb := parse(target)
	return a != nil && b != nil && fa == fb && slices.Compare(b, a) > 0
}

func (m Memory) pending() bool {
	for _, pkg := range strings.Fields(m.read("/run/reboot-required.pkgs")) {
		if strings.HasPrefix(pkg, "linux-image") {
			return true
		}
	}
	running := m.read("/proc/sys/kernel/osrelease")
	for _, p := range []string{"/vmlinuz", "/boot/vmlinuz"} {
		if link, e := os.Readlink(m.path(p)); e == nil && running != "" {
			if v, ok := strings.CutPrefix(filepath.Base(link), "vmlinuz-"); ok && newerKernel(running, v) {
				return true
			}
		}
	}
	return false
}

type swapEntry struct {
	Size     int64  `json:"size_kib"`
	Used     int64  `json:"used_kib"`
	Priority int    `json:"priority"`
	Kind     string `json:"kind"`
}

func (m Memory) swaps() map[string]swapEntry {
	out := map[string]swapEntry{}
	for line := range strings.SplitSeq(m.read("/proc/swaps"), "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && strings.HasPrefix(f[0], "/") {
			out[f[0]] = swapEntry{number(f[2]), number(f[3]), int(number(f[4])), f[1]}
		}
	}
	return out
}

type MemoryOptions struct {
	Preset                              string
	SwapMB, ZramPct, Swappiness         int
	Algorithm                           string
	Early, Replace, Force, ExplicitZram bool
}
type MemoryPlan struct {
	Swap       int    `json:"swap_mb"`
	Zram       int    `json:"zram_mb"`
	Algorithm  string `json:"zram_algo"`
	Swappiness int    `json:"swappiness"`
	Early      bool   `json:"earlyoom"`
}
type MemoryReport struct {
	KernelType    string `json:"kernel_type"`
	ZramAvailable bool   `json:"zram_available"`
	ZramReason    string `json:"zram_reason"`

	Swaps         []swapEntry       `json:"swaps"`
	Container     bool              `json:"is_container"`
	ZramSupported bool              `json:"zram_supported"`
	ZramBusy      bool              `json:"zram_busy"`
	DiskExisting  int               `json:"existing_disk_swap_mb"`
	Schema        int               `json:"schema_version"`
	RAM           int               `json:"ram_mb"`
	Available     int               `json:"available_mb"`
	DiskFree      int64             `json:"disk_free_mb"`
	DiskMax       int               `json:"recommended_swap_mb"`
	Systemd       bool              `json:"systemd"`
	Admin         bool              `json:"cap_sys_admin"`
	Pending       bool              `json:"reboot_pending"`
	Managed       bool              `json:"managed"`
	Other         int               `json:"other_swap_count"`
	Current       MemoryPlan        `json:"current"`
	Plan          MemoryPlan        `json:"plan"`
	Warnings      []string          `json:"warnings"`
	Checks        map[string]string `json:"checks"`
}
type memoryState struct {
	Plan             MemoryPlan
	Files            map[string]string
	Original         map[string]string
	Scores           map[string]string
	UnitScores       map[string]string
	JoinedLine       bool
	Inode            uint64
	Previous         bool
	PreviousActive   bool
	PreviousPriority int
	PreviousLine     string
	PreviousInode    uint64
}

func (m Memory) load() (*memoryState, error) {
	s := &memoryState{Files: map[string]string{}, Original: map[string]string{}, Scores: map[string]string{}, UnitScores: map[string]string{}}
	b, e := os.ReadFile(m.path(memState))
	if os.IsNotExist(e) {
		return s, nil
	}
	if e != nil {
		return nil, e
	}
	st, err := os.Lstat(m.path(memState))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe memory state permissions")
	}
	if json.Unmarshal(b, s) != nil || s.UnitScores == nil || !slices.Contains([]string{"", "zstd", "lz4", "lzo-rle", "lzo"}, s.Plan.Algorithm) || s.Files == nil || s.Original == nil || s.Scores == nil {
		return nil, errors.New("invalid Adam memory state")
	}
	return s, nil
}
func diskLimit(ram int, total, avail int64) int { return remainingDisk(ram, total, avail, 0) }
func remainingDisk(ram int, total, avail, existing int64) int {
	tier := int64(1024)
	if ram >= 1800 {
		tier = 2048
	}
	n := min(tier-existing, avail/4, avail-max((total*15+99)/100, 1024)) / 64 * 64
	if n < 256 {
		return 0
	}
	return int(n)
}
func (m Memory) inode(path string) (uint64, error) {
	fi, e := os.Lstat(m.path(path))
	if e != nil {
		return 0, e
	}
	if !fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
		return 0, errors.New("unsafe swap file")
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Ino), nil
}
func (m Memory) probe(s *memoryState) (MemoryReport, string, error) {
	ram, avail := m.info()
	total, free, fs, e := m.ops.Space(m.root)
	r := MemoryReport{Schema: 1, RAM: int(ram / 1024), Available: int(avail / 1024), DiskFree: free, Systemd: m.exists("/run/systemd/system"), Pending: m.pending(), Admin: m.admin(), Managed: m.exists(memState), Current: s.Plan, Plan: s.Plan, Warnings: []string{}}
	if e != nil || ram <= 0 {
		return r, fs, errors.New("cannot read memory or disk capacity")
	}
	r.KernelType = kernelType(m.read("/proc/sys/kernel/osrelease"))
	r.Container = m.container()
	r.Swaps = []swapEntry{}
	swaps := m.swaps()
	var disk int64
	for _, path := range slices.Sorted(maps.Keys(swaps)) {
		v := swaps[path]
		if strings.HasPrefix(path, "/dev/zram") {
			v.Kind = "zram"
		} else if path == swapPath && s.Inode != 0 {
			v.Kind = "adam"
		} else {
			if v.Kind != "partition" {
				v.Kind = "file"
			}
			disk += v.Size
		}
		r.Swaps = append(r.Swaps, v)
		if v.Kind != "adam" && (path != zdev || s.Plan.Zram == 0) {
			r.Other++
		}
	}
	r.DiskExisting = int((disk + 1023) / 1024)
	r.DiskMax = remainingDisk(r.RAM, total, free, int64(r.DiskExisting))
	r.ZramSupported, r.ZramBusy = m.zramProbe(s, r.Systemd, swaps)
	switch {
	case r.Container:
		r.ZramReason = "container"
	case !r.Admin:
		r.ZramReason = "no_admin"
	case !r.Systemd:
		r.ZramReason = "no_systemd"
	case !r.ZramSupported:
		r.ZramReason = "module_unavailable"
	case r.ZramBusy:
		r.ZramReason = "device_busy"
	case r.Pending:
		r.ZramReason = "reboot_first"
	default:
		r.ZramAvailable = true
		r.ZramReason = "ready"
	}
	if r.Container {
		r.Warnings = append(r.Warnings, "container")
	}
	if !r.Systemd {
		r.Warnings = append(r.Warnings, "no_systemd")
	}
	if !r.ZramSupported {
		r.Warnings = append(r.Warnings, "module_unavailable")
	}
	if r.ZramBusy {
		r.Warnings = append(r.Warnings, "device_busy")
	}
	if r.Pending {
		r.Warnings = append(r.Warnings, "reboot_first")
	}
	if !r.Admin {
		r.Warnings = append(r.Warnings, "no_admin")
	}
	r.Checks = m.checks(s, r, swaps)
	return r, fs, nil
}
func (m Memory) Status() (MemoryReport, error) {
	s, e := m.load()
	if e != nil {
		return MemoryReport{}, e
	}
	r, _, e := m.probe(s)
	return r, e
}

func (m Memory) plan(s *memoryState, r *MemoryReport, o MemoryOptions, fs string) error {
	if !slices.Contains([]string{"recommended", "custom", "disk", "zram"}, o.Preset) || !slices.Contains([]string{"auto", "zstd", "lz4", "lzo-rle", "lzo"}, o.Algorithm) || o.ZramPct < 0 || o.ZramPct > 100 || o.Swappiness < -1 || o.Swappiness >= 150 || o.SwapMB < -1 || o.SwapMB > 2048 || o.SwapMB > 0 && (o.SwapMB < 256 || o.SwapMB%64 != 0) {
		return errors.New("invalid memory options")
	}
	p := MemoryPlan{Swap: o.SwapMB, Algorithm: o.Algorithm, Early: o.Early, Swappiness: o.Swappiness}
	if p.Swap < 0 {
		p.Swap = r.DiskMax
		if s.Plan.Swap > 0 {
			p.Swap = s.Plan.Swap
		}
	}
	if o.Preset == "zram" {
		p.Swap = 0
	}
	if r.Container {
		return errors.New("容器内禁止内存调优 / container blocked even with CAP_SYS_ADMIN")
	}
	if o.Preset == "zram" && o.ZramPct == 0 {
		return errors.New("zram preset requires a positive percentage")
	}
	if o.ZramPct > 0 && o.Preset != "disk" {
		if !r.Systemd || !r.ZramSupported || r.ZramBusy {
			r.Warnings = append(r.Warnings, "zram_unavailable")
			if o.Preset == "zram" || o.ExplicitZram {
				return errors.New("zram unavailable or occupied / zram 不可用或被占用")
			}
		} else {
			p.Zram = min(2048, max(256, r.RAM*o.ZramPct/100))
			if r.Pending {
				p.Algorithm = s.Plan.Algorithm
				p.Zram = s.Plan.Zram
			}
		}
	}
	if p.Zram == 0 {
		p.Algorithm = ""
	} else if s.Plan.Zram > 0 && o.Algorithm == "auto" {
		p.Algorithm = s.Plan.Algorithm
	}
	if p.Swap > 0 && s.Inode == 0 && m.exists(swapPath) && !o.Replace {
		p.Swap = 0
		r.Warnings = append(r.Warnings, "preserved")
	}
	if p.Swap > 0 && p.Swap != s.Plan.Swap {
		if fs == "" || fs == "unsupported" {
			if o.SwapMB > 0 {
				return errors.New("unsupported swap filesystem")
			}
			p.Swap = 0
			r.Warnings = append(r.Warnings, "unsupported_fs")
		}
		if int64(swapSpaceNeeded(p.Swap, s.Plan.Swap)) > r.DiskFree-512 && p.Swap != 0 {
			return errors.New("swap must leave at least 512 MiB free")
		}
	}
	if p.Swap == 0 && o.Preset != "zram" && r.DiskMax == 0 && r.DiskExisting == 0 {
		r.Warnings = append(r.Warnings, "low_disk")
	}
	if p.Swappiness < 0 {
		p.Swappiness = 10
		if p.Zram > 0 {
			p.Swappiness = 60
		}
	}
	r.Plan = p
	if !r.Admin {
		return errors.New("缺少 CAP_SYS_ADMIN，容器内禁止启用 swap/zram / CAP_SYS_ADMIN required for swap/zram")
	}
	if p.Early && !r.Systemd {
		return errors.New("earlyoom requires systemd")
	}
	if p.Swap+p.Zram == 0 && (r.DiskExisting == 0 || o.Preset == "zram") {
		return errors.New("no usable swap target / 没有可用的 swap 目标")
	}
	return nil
}

func (m Memory) container() bool {
	if m.exists("/proc/vz") && !m.exists("/proc/bc") || m.exists("/.dockerenv") || m.exists("/run/.containerenv") {
		return true
	}
	virt := m.read("/run/systemd/container")
	if m.root == "/" && virt == "" {
		virt = service.DetectVirt()
	}
	switch strings.ToLower(virt) {
	case "docker", "podman", "lxc", "lxc-libvirt", "openvz", "nspawn", "systemd-nspawn", "container", "container-other", "wsl":
		return true
	}
	return false
}
func (m Memory) zramProbe(s *memoryState, systemd bool, swaps map[string]swapEntry) (bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	supported := m.exists(zsys + "disksize")
	if !supported {
		// modinfo alone cannot prove the running kernel can load the module.
		release := m.read("/proc/sys/kernel/osrelease")
		if release != "" && strings.Contains(m.read("/boot/config-"+release), "# CONFIG_ZRAM is not set") {
			return false, false
		}
		out, e := m.ops.Run(ctx, "modprobe", "-n", "-v", "zram")
		supported = e == nil && !strings.Contains(out, "install ")
	}
	_, active := swaps[zdev]
	busy := (active || number(m.read(zsys+"disksize")) > 0) && !m.ownsZram(s.Plan)
	if systemd {
		for _, unit := range []string{"zramswap.service", "zram-tools.service", "systemd-zram-setup@zram0.service"} {
			if _, err := m.ops.Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
				return supported, true
			}
		}
	}
	return supported, busy
}
