package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	events "github.com/siyep/nowhere-/core/internal/notify"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/fleet"
	"github.com/siyep/nowhere-/core/internal/lock"
)

func fleetMenu(g guide) ([]string, error) {
	op, e := g.choose("主节点管理及备份", "0", choice{"nodes", "节点清单管理"}, choice{"status", "节点状态"}, choice{"doctor", "节点诊断"}, choice{"upgrade", "先试点一台，再逐台升级，出错即停"}, choice{"storage", "异地备份（Cloudflare R2）"}, choice{"export", "离线聚合导出"}, choice{"restore", "恢复到指定节点"}, choice{"audit", "节点漂移巡检"}, choice{"rollout", "核心灰度升级"}, choice{"relink", "预览或更新中转地址"}, choice{"render", "本机离线渲染四端配置"}, choice{"0", "返回"})
	if e != nil {
		return nil, e
	}
	switch op {
	case "nodes":
		op, e = g.choose("节点清单管理", "list", choice{"list", "列出节点"}, choice{"add", "添加节点"}, choice{"edit", "替换节点设置"}, choice{"remove", "删除节点"}, choice{"0", "返回"})
	case "storage":
		op, e = g.choose("异地备份（Cloudflare R2）", "backup", choice{"backup", "立即加密备份"}, choice{"objects", "列出备份"}, choice{"download", "下载并解密到新文件"}, choice{"schedule", "每日定时备份"}, choice{"0", "返回"})
	}
	if e != nil || op == "0" {
		return nil, e
	}
	args := []string{op}
	ask := func(k, label string) {
		if e != nil {
			return
		}
		var v string
		v, e = g.line(label)
		if v != "" {
			args = append(args, "--"+k, v)
		}
	}
	switch op {
	case "audit":
		ask("baseline", "期望基线文件（留空仅检查安全项）")
		ask("nodes", "节点别名（逗号分隔，留空全部）")
	case "rollout":
		core, err := g.choose("核心灰度升级", "0", choice{"xray", "Xray"}, choice{"realm", "Realm"}, choice{"snell", "Snell"}, choice{"nowhere", "Nowhere"}, choice{"0", "返回"})
		if err != nil || core == "0" {
			return nil, err
		}
		args = []string{"upgrade", "--core", core, "--canary"}
		ask("version", "目标版本（含版本号）")
		ask("canary-node", "首台节点别名（留空使用第一台）")
		if e != nil {
			return nil, e
		}
		ok, err := g.confirm("先试点一台，验证通过后逐台升级？选择否仅预检。", false)
		if err != nil {
			return nil, err
		}
		if !ok {
			args = append(args, "--dry-run")
		}
	case "relink":
		ask("node", "节点名称")
		ask("new-ip", "目标新公网 IP")
		if e != nil {
			return nil, e
		}
		ok, err := g.confirm("同步上游 Realm 并重导四端配置？选择否仅预览。", false)
		if err != nil {
			return nil, err
		}
		if ok {
			args = append(args, "--apply", "--re-export")
		}
	case "render":
		args = append(args, "--all")
		ask("out", "新的输出路径")
	case "add", "edit", "remove", "objects", "restore":
		ask("node", "节点名称")
	case "backup":
		ask("node", "节点名称（留空全部）")
	case "upgrade":
		args = append(args, "--canary")
	}
	switch op {
	case "add", "edit":
		g.print("请先核对 SSH 主机指纹并加入 known_hosts。仅记录密钥路径。")
		ask("host", "SSH 主机")
		ask("port", "SSH 端口（默认 60000）")
		ask("user", "SSH 用户（默认 root）")
		ask("identity", "私钥绝对路径")
		ask("via", "导出中转节点名称（可留空）")
	case "restore", "download":
		ask("object", "备份对象名（含来源节点）")
		if op == "restore" {
			ask("new-ip", "目标新公网 IP（留空保留原配置）")
		}
	case "schedule":
		ask("hour", "每日执行小时（0–23，默认 3，-1 取消）")
	}
	if slices.Contains([]string{"backup", "objects", "restore", "download", "schedule"}, op) {
		ask("config", "R2 私密配置文件路径（留空使用环境变量）")
	}
	if op == "download" || op == "export" {
		ask("out", "新的输出路径")
	}
	if e != nil {
		return nil, e
	}
	if slices.Contains([]string{"upgrade", "edit", "remove", "restore", "schedule", "backup"}, op) {
		yes, e := g.confirm("确认执行此操作？恢复会覆盖目标配置，备份按保留份数轮换。", false)
		if e != nil || !yes {
			return nil, e
		}
	}
	return args, nil
}

func fleetCommand(g guide, opts cliOpts, args []string) error {
	if len(args) == 0 && g.ui.IsTerminal() && !opts.NonInteractive {
		a, e := fleetMenu(g)
		if e != nil || len(a) == 0 {
			return e
		}
		args = a
		opts.AssumeYes = true
		var code int
		switch args[0] {
		case "audit":
			code = fleetOps(args, g.out, opts)
		case "relink":
			code = relinkCommand(args[1:], g.out, opts)
		case "render":
			code = renderCommand(args[1:], g.out)
		case "upgrade":
			if slices.Contains(args, "--core") {
				code = fleetOps(args, g.out, opts)
			} else {
				break
			}
		}
		if code != 0 {
			return fmt.Errorf("%s (%d)", g.loc.T("请检查巡检或操作结果"), code)
		}
		if args[0] == "audit" || args[0] == "relink" || args[0] == "render" || slices.Contains(args, "--core") {
			return nil
		}
	}
	if len(args) == 0 {
		return errors.New("adam fleet list|add|edit|remove|status|doctor|upgrade|backup|objects|download|restore|schedule|export")
	}
	op := args[0]
	base, e := os.UserConfigDir()
	if e != nil {
		return e
	}
	fs := flag.NewFlagSet("fleet", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inv := fs.String("inventory", filepath.Join(base, "adam", "fleet.json"), "inventory")
	var n fleet.Node
	fs.StringVar(&n.Name, "node", "", "name")
	fs.StringVar(&n.Host, "host", "", "host")
	fs.IntVar(&n.Port, "port", 60000, "SSH")
	fs.StringVar(&n.User, "user", "root", "user")
	fs.StringVar(&n.Identity, "identity", "", "key file")
	fs.StringVar(&n.Via, "via", "", "relay")
	only := fs.Bool("canary-only", false, "upgrade first host and stop")
	canary := fs.Bool("canary", false, "pilot")
	cfg := fs.String("config", "", "R2 file")
	obj := fs.String("object", "", "object")
	out := fs.String("out", "", "output")
	relink := fs.Bool("relink", false, "update upstream rules after restore")
	ip := fs.String("new-ip", "", "destination IP")
	hour := fs.Int("hour", 3, "hour")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errors.New("invalid fleet options")
	}
	if *relink && (op != "restore" || *ip == "" || n.Name == "") {
		return errors.New("relink requires restore, node and new IP")
	}
	if *only && op != "upgrade" {
		return errors.New("--canary-only requires upgrade")
	}
	if !opts.AssumeYes && slices.Contains([]string{"upgrade", "restore", "schedule", "unpack"}, op) {
		return errors.New("explicit --yes required")
	}
	if op == "pack" || op == "unpack" {
		return streamBackup(g, opts, op, *ip)
	}
	ns, e := fleet.Load(*inv)
	if e != nil {
		return e
	}
	i := ns.Find(n.Name)
	switch op {
	case "list":
		for _, v := range ns {
			fmt.Fprintln(g.out, v.Name, v.Host, v.Port, v.Via)
		}
		return nil
	case "add":
		return append(ns, n).Save(*inv)
	case "remove", "edit":
		if i < 0 {
			return errors.New("unknown node")
		}
		if op == "edit" {
			ns[i] = n
		} else {
			ns = slices.Delete(ns, i, i+1)
		}
		return ns.Save(*inv)
	case "schedule":
		return scheduleFleet(*inv, *cfg, *hour)
	case "export":
		if *out == "" || len(ns) == 0 {
			return errors.New("need nodes and --out")
		}
		g.print("导出目录含明文凭证，请妥善保管，切勿公开分享。")
		return ns.ExportWithWarnings(*out, fleet.SSH, func(format, name string) {
			fmt.Fprintln(g.out, g.loc.T("已跳过不支持或缺少中转的链路"), format, name)
		})
	}
	if n.Name != "" {
		if i < 0 {
			return errors.New("unknown node")
		}
		ns = ns[i : i+1]
	}
	if len(ns) == 0 {
		return errors.New("empty inventory")
	}
	switch op {
	case "status", "doctor", "upgrade":
		if *only {
			ns = ns[:1]
		}
		return ns.Run(g.out, fleet.SSH, op, *canary || *only)
	case "backup", "objects", "download", "restore":
	default:
		return errors.New("unknown fleet operation")
	}
	s, e := fleet.Settings(*cfg)
	if e != nil {
		return e
	}
	switch op {
	case "backup", "objects":
		for _, v := range ns {
			if op == "objects" {
				keys, e := s.List(v.Name)
				if e != nil {
					return e
				}
				for _, k := range keys {
					fmt.Fprintln(g.out, k)
				}
				continue
			}
			var key string
			stage := "archive"
			e = privateArchive(func(w io.Writer) error { return fleet.Stream(v, nil, w, "fleet", "pack") }, func(f *os.File) error {
				var err error
				stage = "upload"
				key, err = s.Upload(v.Name, f)
				return err
			})
			_ = events.Emit(context.Background(), events.Event{NodeID: v.Name, Type: events.EventR2BackupFail, Severity: events.Critical, Fingerprint: "r2", Recovery: e == nil, Meta: map[string]string{"alias": v.Name, "stage": stage}})
			if e != nil {
				return e
			}
			fmt.Fprintln(g.out, key)
		}
		return nil
	case "restore", "download":
		if op == "restore" && *ip != "" {
			if _, e := migrationIP(*ip); e != nil {
				return e
			}
		}
		return privateArchive(func(w io.Writer) error { return s.Download(*obj, w) }, func(data *os.File) error {
			if op == "download" {
				f, e := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					return e
				}
				_, e = io.Copy(f, data)
				e = errors.Join(e, f.Close())
				if e != nil {
					os.Remove(*out)
				}
				return e
			}
			if n.Name == "" {
				return errors.New("restore requires --node")
			}
			cmd := []string{"--yes", "fleet", "unpack"}
			if *ip != "" {
				cmd = append(cmd, "--new-ip", *ip)
			}
			target := ns[0]
			if *ip != "" {
				target.Host = *ip
			}
			if err := fleet.Stream(target, data, io.Discard, cmd...); err != nil {
				return err
			}
			if *ip != "" {
				return afterRestore(g, opts, *inv, n.Name, *ip, *relink)
			}
			return nil
		})
	}
	return nil
}

func privateArchive(write func(io.Writer) error, use func(*os.File) error) error {
	dir, e := os.MkdirTemp("", "adam-check-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	f, e := os.CreateTemp(dir, "*.tgz")
	if e != nil {
		return e
	}
	defer f.Close()
	if e = write(fleet.ArchiveWriter(f)); e != nil {
		return e
	}
	if e = backup.ValidateArchive(f.Name()); e != nil {
		return e
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	return use(f)
}

func streamBackup(g guide, o cliOpts, op, ip string) error {
	if !o.NonInteractive || os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Getenv("SSH_CONNECTION") == "" {
		return errors.New("requires noninteractive SSH root session")
	}
	dir, e := os.MkdirTemp("", "adam-stream-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	if op == "pack" {
		if f, ok := g.out.(*os.File); ok {
			if st, e := f.Stat(); e != nil || st.Mode()&os.ModeCharDevice != 0 {
				return errors.New("refusing terminal output")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		l, e := lock.Acquire(ctx, "/run/adam-maintain.lock")
		if e != nil {
			return e
		}
		defer l.Close()
		p, e := backup.Create("/", dir, "")
		if e != nil {
			return e
		}
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = io.Copy(fleet.ArchiveWriter(g.out), f)
		return e
	}
	p := filepath.Join(dir, "input.tgz")
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = io.Copy(fleet.ArchiveWriter(f), os.Stdin)
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	args := []string{p}
	if ip != "" {
		args = append(args, "--new-ip", ip)
	}
	o.remoteRestore = true
	if handleRestore(args, io.Discard, io.Discard, o, g.loc) != 0 {
		return errors.New("restore failed")
	}
	return nil
}

func scheduleFleet(inv, cfg string, hour int) error {
	const file = "/etc/cron.d/adam-fleet"
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return errors.New("root required")
	}
	if hour == -1 {
		return os.Remove(file)
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if !fleet.Path.MatchString(inv) || !fleet.Path.MatchString(cfg) || !fleet.Path.MatchString(exe) || hour < 0 || hour > 23 {
		return errors.New("absolute private paths and hour 0..23 required")
	}
	if _, e = fleet.Settings(cfg); e != nil {
		return e
	}
	line := "PATH=/usr/local/bin:/usr/bin:/bin\n0 " + strconv.Itoa(hour) + " * * * root " + exe + " --non-interactive fleet backup --inventory " + inv + " --config " + cfg + "\n"
	return config.WriteAtomic(file, []byte(line), 0644)
}
