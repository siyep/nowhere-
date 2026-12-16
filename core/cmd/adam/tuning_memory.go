package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/tuning"
)

var memoryWarnings = map[string]string{
	"device_busy":        "zram0 已被其他服务或进程占用。",
	"module_unavailable": "当前内核未检测到可用的 zram 设备或可加载模块。",
	"module_load_failed": "当前内核未能加载 zram 模块或创建设备，已改用磁盘交换空间。",
	"container":          "容器中禁止修改交换空间和内核参数。",
	"zram_unavailable":   "zram 不可用或已被占用，推荐方案改用磁盘交换空间。",

	"no_admin":       "缺少 CAP_SYS_ADMIN，容器内无法启用 swap 或 zram。",
	"no_systemd":     "非 systemd 环境，跳过 zram 服务和 OOM 保活。",
	"reboot_first":   "检测到待重启更新，请重启后再启用或调整 zram。",
	"low_disk":       "磁盘安全额度不足 256 MiB，仅使用可用的 zram。",
	"preserved":      "保留已有的非托管 /swapfile.adam，替换须显式指定 --replace-existing。",
	"unsupported_fs": "文件系统不支持安全创建交换文件，跳过磁盘 swap。",
}

func (t tuningCLI) memoryPanel(r tuning.MemoryReport, plan bool) {
	tr := t.loc.T
	fmt.Fprintf(t.out, "\n%s · RAM %d MiB · %s %d MiB · %s %d MiB\n", tr("内存优化"), r.RAM, tr("可用内存"), r.Available, tr("磁盘可用"), r.DiskFree)
	fmt.Fprintf(t.out, "%s %s · %s %t · %s %s\n", tr("内核类型"), r.KernelType, tr("zram 可用"), r.ZramAvailable, tr("检测原因"), r.ZramReason)
	p, label := r.Current, "当前托管配置"
	if plan {
		p, label = r.Plan, "预计配置"
	}
	fmt.Fprintf(t.out, "%s  zram=%d MiB %s  /swapfile.adam=%d MiB  swappiness=%d  earlyoom=%t\n", tr(label), p.Zram, p.Algorithm, p.Swap, p.Swappiness, p.Early)
	fmt.Fprintf(t.out, "%s %d MiB · %s %d\n", tr("推荐磁盘 swap"), r.DiskMax, tr("其他交换设备数"), r.Other)
	for _, w := range r.Warnings {
		fmt.Fprintln(t.out, tr(memoryWarnings[w]))
	}
}
func (t tuningCLI) memoryMenu(ctx context.Context) error {
	for {
		r, e := tuning.HostMemory().Status()
		if e != nil {
			return e
		}
		t.memoryPanel(r, false)
		fmt.Fprintln(t.out, t.loc.T("先用压缩内存，再用磁盘兜底。不会修改云商 /swapfile 或交换分区。"))
		a, e := t.selection("内存优化", []choice{{"apply", "一键推荐（50% zram + 安全磁盘额度）"}, {"custom", "自定义交换空间和内核参数"}, {"resize", "调整托管交换文件大小"}, {"remove", "卸载内存优化并恢复原值"}})
		if e != nil || len(a) == 0 {
			return e
		}
		if a[0] == "resize" || a[0] == "custom" {
			custom := a[0] == "custom"
			fields := []struct{ k, label, def string }{{"swap-mb", "磁盘 MiB（256–2048，64 的倍数）", strconv.Itoa(r.DiskMax)}, {"zram-pct", "zram 百分比（0 关闭，1–100）", "50"}, {"zram-algo", "压缩算法（auto / zstd / lz4 / lzo-rle / lzo）", "auto"}, {"swappiness", "交换倾向（0–149，留空自动）", ""}}
			if custom {
				a = []string{"apply", "--preset", "custom"}
				fields[0].label = "磁盘 MiB（0 关闭，256–2048，64 的倍数）"
			} else {
				fields = fields[:1]
				if r.DiskMax == 0 {
					fields[0].def = strconv.Itoa(max(256, r.Current.Swap))
				}
			}
			for _, f := range fields {
				value, e := t.ui.Line(t.loc.T(f.label) + " [" + f.def + "] ")
				if e != nil {
					return e
				}
				if value == "" {
					value = f.def
				}
				if value != "" {
					a = append(a, "--"+f.k, value)
				}
			}
			if custom {
				ok, e := t.confirm("启用已安装的 earlyoom？低内存时可能终止进程。", false, false)
				if e != nil {
					return e
				}
				if ok {
					a = append(a, "--with-earlyoom")
				}
			}
		}
		if e = t.memory(ctx, a); e != nil {
			fmt.Fprintln(t.err, e)
		}
	}
}

func (t tuningCLI) memory(ctx context.Context, args []string) error {
	if len(args) == 0 {
		if t.interactive() {
			return t.memoryMenu(ctx)
		}
		args = []string{"status"}
	}
	op := args[0]
	m := tuning.HostMemory()
	live := os.Geteuid() == 0 && os.Getenv("ADAM_ROOT_PREFIX") == ""
	if op == "_zram-up" || op == "_down" {
		if !live || len(args) != 1 {
			return errors.New("invalid zram unit invocation")
		}
		return m.ZramUnit(ctx, op == "_zram-up")
	}
	fs := flag.NewFlagSet("memory", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	js := fs.Bool("json", false, "")
	var dry bool
	o := tuning.MemoryOptions{SwapMB: -1, Swappiness: -1, Algorithm: "auto", ZramPct: 50, Preset: "recommended"}
	if op != "status" {
		fs.BoolVar(&dry, "dry-run", false, "")
	}
	if op == "remove" {
		fs.BoolVar(&o.Force, "force", false, "")
	}
	if op == "apply" || op == "resize" {
		fs.IntVar(&o.SwapMB, "swap-mb", -1, "")
	}
	if op == "apply" {
		fs.StringVar(&o.Preset, "preset", "recommended", "")
		fs.IntVar(&o.ZramPct, "zram-pct", 50, "")
		fs.StringVar(&o.Algorithm, "zram-algo", "auto", "")
		fs.IntVar(&o.Swappiness, "swappiness", -1, "")
		fs.BoolVar(&o.Early, "with-earlyoom", false, "")
		fs.BoolVar(&o.Replace, "replace-existing", false, "")
	}
	if !slices.Contains([]string{"status", "apply", "resize", "remove"}, op) || fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errors.New("adam tune memory status|apply|resize|remove [--json] [--dry-run] [--yes]")
	}
	invalid := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "zram-pct" && o.ZramPct > 0 {
			o.ExplicitZram = true
		}
		if (f.Name == "swap-mb" || f.Name == "swappiness") && strings.HasPrefix(f.Value.String(), "-") {
			invalid = true
		}
	})
	if invalid {
		return errors.New("negative memory option")
	}
	var r tuning.MemoryReport
	var e error
	if op == "status" {
		r, e = m.Status()
	} else {
		if !dry && !live {
			return errors.New("memory changes require root on the live host")
		}
		r, e = m.Change(ctx, op, o, true)
		if e == nil && !dry {
			if !t.opts.AssumeYes {
				if !t.interactive() || *js {
					return errors.New("memory changes require --yes")
				}
				t.memoryPanel(r, true)
				ok, err := t.confirm("确认更改交换空间和内存设置？请先保存工作。", false, false)
				if err != nil || !ok {
					return err
				}
			}
			r, e = m.Change(ctx, op, o, false)
		}
	}
	if e != nil && r.Schema == 0 {
		return e
	}
	if *js {
		if err := json.NewEncoder(t.out).Encode(r); err != nil {
			return err
		}
	} else {
		t.memoryPanel(r, dry)
	}
	return e
}

func printMemoryChecks(w io.Writer, loc i18n.Localizer, checks map[string]string) {
	if len(checks) == 0 {
		return
	}
	fmt.Fprintln(w, loc.T("内存优化"))
	for _, k := range slices.Sorted(maps.Keys(checks)) {
		fmt.Fprintf(w, "  %-12s %s\n", k, checks[k])
	}
}
