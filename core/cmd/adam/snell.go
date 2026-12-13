package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
)

type snellCLI struct {
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	out     io.Writer
}

func handleSnell(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	screen := snellCLI{
		control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
			Runner: execx.Runner{Out: stdout, Err: stderr}},
		ui: opts.prompter(stderr), opts: opts, loc: loc, out: stdout,
	}
	var err error
	if len(args) == 0 || args[0] == "menu" {
		err = screen.menu()
	} else {
		err = screen.run(args[0], args[1:])
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (s snellCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	switch action {
	case "ports":
		return s.showPorts()
	case "config", "info":
		lines, err := snell.ClientLines(ctx)
		if err != nil && s.interactive() && !exists(snell.Binary) {
			return fmt.Errorf("%s: %w", s.loc.T("Snell 尚未安装，请运行 adam snell install"), err)
		}
		if s.interactive() && err == nil {
			fmt.Fprintln(s.out, s.loc.T("配置文件 :"), snellConfigPath)
		}
		for _, line := range lines {
			fmt.Fprintln(s.out, line)
		}
		if s.interactive() && err == nil {
			guide{s.out, s.ui, s.loc}.print("提示：mode 须与服务端一致；Snell v6 已移除 QUIC 代理模式，客户端建议屏蔽 QUIC 回退 HTTP/2。")
		}
		return err
	case "status":
		if s.interactive() {
			return s.status(ctx)
		}
		return snell.Status(ctx, s.control)
	case "logs":
		port := 0
		if len(args) > 1 {
			return fmt.Errorf("usage: adam snell logs [port]")
		}
		if len(args) == 1 {
			p, err := strconv.Atoi(args[0])
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid Snell port")
			}
			port = p
		} else if s.interactive() {
			if rows, err := snell.Listeners(); err == nil && len(rows) > 1 {
				g := guide{s.out, s.ui, s.loc}
				choices := []choice{{"0", "全部端口日志（snell + snell-port@*）"}}
				for _, row := range rows {
					label := fmt.Sprintf("附加端口 %d（snell-port@%d）", row.Port, row.Port)
					if row.Primary {
						label = fmt.Sprintf("主端口 %d（snell）", row.Port)
					}
					choices = append(choices, choice{strconv.Itoa(row.Port), label})
				}
				picked, err := g.choose("选择日志范围", "0", choices...)
				if err != nil {
					if err == errWizardCanceled {
						return nil
					}
					return err
				}
				port, _ = strconv.Atoi(picked)
			}
		}
		g := guide{s.out, s.ui, s.loc}
		logFn := snell.Logs
		if port != 0 {
			logFn = func(c context.Context, ctl service.Controller, follow bool) error {
				return snell.LogsForPort(c, ctl, port, follow)
			}
		}
		return g.serviceLogs(s.interactive(), "实时日志（Ctrl+C 返回）", logFn, s.control)
	case "health":
		if s.interactive() {
			return s.health(ctx)
		}
		return snell.Healthy(ctx, s.control)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Snell configuration changes require root on the live host")
	}
	switch action {
	case "install", "reconfig", "add-port":
		return s.configure(ctx, action, args)
	case "update", "check":
		version, err := snell.Update(ctx, s.control, s.updateUI())
		if err == nil && version != "" {
			fmt.Fprintln(s.out, "Snell "+version)
			if s.interactive() {
				fmt.Fprintln(s.out, s.loc.T("Snell 二进制已更新到"), version)
				if s.control.Init == "none" {
					fmt.Fprintln(s.out, s.loc.T("无 init 环境，Snell 服务未启动"))
				}
			}
		} else if err != nil && s.interactive() {
			return (guide{s.out, s.ui, s.loc}).serviceFailure(err, s.control, "snell", "Snell 更新失败")
		}
		return err
	case "del-port":
		return s.deletePort(ctx, args)
	case "auto":
		return s.auto(ctx, args)
	case "log-level":
		return s.logLevel(ctx, args)
	case "repair":
		if handleModuleRepair("snell-repair", "Snell 一键修复", s.out, s.control.Runner.Err, s.opts, s.loc) != 0 {
			return fmt.Errorf("Snell repair failed")
		}
		return nil
	case "restart":
		err := snell.Repair(ctx, s.control)
		if !s.interactive() {
			return err
		}
		if err == nil {
			guide{s.out, s.ui, s.loc}.print("Snell 已重启（含全部附加端口）")
			return nil
		}
		if s.control.Init == "systemd" {
			_ = s.control.Runner.Run(ctx, "journalctl", "-u", "snell", "-u", "snell-port@*", "-n", "20", "--no-pager")
		}
		return fmt.Errorf("%s %w", s.loc.T("重启后未检测到服务正常监听："), err)
	case "uninstall":
		return s.uninstall(ctx)
	default:
		return fmt.Errorf("unknown Snell command %q", action)
	}
}

func (s snellCLI) newMajor(tag string) {
	fmt.Fprintf(s.out, "%s %s%s\n", s.loc.T("官方已发布更高大版本"), tag,
		s.loc.T("：跨大版本需要客户端同步升级、配置格式也可能变化，本脚本不自动处理"))
}

func (s snellCLI) updateUI() snell.UpdateUI {
	g := guide{s.out, s.ui, s.loc}
	if !s.interactive() {
		return snell.UpdateUI{Audit: g.serviceProgress}
	}
	return snell.UpdateUI{
		Audit: g.serviceProgress,
		Current: func(tag, channel string) {
			g.heading("检查 Snell 更新")
			fmt.Fprintln(s.out, s.loc.T("当前版本:"), tag, "("+channel+")")
			g.print("正在查询 Surge 官方发布页 ...")
		},
		Review: func(tag, preview, major string, newer bool) (bool, error) {
			if major != "" {
				s.newMajor(major)
			}
			if tag == "" {
				if preview != "" {
					fmt.Fprintf(s.out, "%s %s%s\n", s.loc.T("当前未发现可用 v6 正式版，测试版最新为"), preview, s.loc.T("（可在「自动更新」里切到 beta 通道）"))
				}
				return false, nil
			}
			fmt.Fprintln(s.out, s.loc.T("官方最新:"), tag)
			if !newer {
				g.print("已经是最新版本")
				return false, nil
			}
			if s.opts.AssumeYes {
				return true, nil
			}
			ok, err := g.confirm(s.loc.T("升级到")+" "+tag+s.loc.T("？（服务会重启，约 2 秒中断；启动失败自动回滚）"), true)
			if err == nil && !ok {
				g.print("已取消")
			}
			return ok, err
		},
	}
}

func (s snellCLI) configure(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet("snell "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", 0, "listen port")
	targetPort := fs.Int("target-port", 0, "existing listener port to edit")
	listenHost := fs.String("listen-host", "", "listen bind IP(s) or wildcard")
	mode := fs.String("mode", "", "Snell traffic mode")
	dns := fs.String("dns", "", "DNS address preference")
	dnsServers := fs.String("dns-servers", "", "custom upstream DNS IPs (comma-separated, '-' to clear)")
	egressIface := fs.String("egress-interface", "", "egress network interface ('-' to clear)")
	allowPublicRaw := fs.Bool("allow-public-unsafe-raw", false, "allow unsafe-raw on wildcard or public listen address")
	fs.String("public-host", "", "client-facing host")
	fs.String("name", "", "client node name")
	fs.String("channel", "", "release channel")
	fs.String("reuse", "", "Surge client reuse flag (true|false)")
	fs.String("tfo", "", "Surge client tfo flag (true|false)")
	tag := fs.String("tag", "", "official release tag")
	auto := fs.Bool("auto", false, "enable scheduled updates")
	pskFile := fs.String("psk-file", "", "file containing the PSK")
	rotate := fs.Bool("generate-psk", false, "generate a new PSK")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *port < 0 || *port > 65535 || *targetPort < 0 || *targetPort > 65535 {
		return fmt.Errorf("invalid Snell configuration arguments")
	}
	changes := snell.Config{
		Port:                 *port,
		ListenHost:           *listenHost,
		Mode:                 *mode,
		DNS:                  *dns,
		DNSServers:           *dnsServers,
		EgressInterface:      *egressIface,
		GeneratePSK:          *rotate,
		AllowPublicUnsafeRaw: *allowPublicRaw,
	}
	values := make(map[string]string)
	fs.Visit(func(f *flag.Flag) {
		if key := map[string]string{
			"public-host": "SNELL_PUBLIC_HOST",
			"name":        "SNELL_NODE_NAME",
			"channel":     "SNELL_CHANNEL",
			"reuse":       "SNELL_REUSE",
			"tfo":         "SNELL_TFO",
		}[f.Name]; key != "" {
			values[key] = f.Value.String()
		}
	})
	if *pskFile != "" {
		psk, err := prompt.SecretFile(*pskFile, 256)
		if err != nil {
			return err
		}
		changes.PSK = psk
	}
	guided := action == "install" && len(args) == 0 && s.interactive()
	if guided {
		if err := s.guidedSnell(ctx, &changes, values); err != nil {
			if err == errWizardCanceled {
				fmt.Fprintln(s.out, s.loc.T("已取消"))
				return nil
			}
			return err
		}
	} else if len(args) == 0 && s.interactive() {
		if err := s.readConfiguration(action, targetPort, &changes, values); err != nil {
			if err == errWizardCanceled {
				return nil
			}
			return err
		}
	}
	if !guided && changes.Mode == "unsafe-raw" && s.interactive() {
		ok, err := s.ask("unsafe-raw 为明文传输，确认？")
		if err != nil || !ok {
			return err
		}
		if changes.ListenHost == "" && !changes.AllowPublicUnsafeRaw {
			guide{s.out, s.ui, s.loc}.print("unsafe-raw 默认仅绑定回环地址 127.0.0.1（如需公网监听请通过 --listen-host 与 --allow-public-unsafe-raw 显式指定）")
			changes.ListenHost = "127.0.0.1"
		}
	}
	if action == "install" {
		g := guide{s.out, s.ui, s.loc}
		installUI := snell.InstallUI{Audit: g.serviceProgress}
		if guided {
			g.print("正在查询官方最新版本（发布页 + 下载站探测，约几秒）...")
			installUI.ConfirmPreview = func(tag string) (bool, error) {
				fmt.Fprintf(s.out, s.loc.T("正式版通道暂未发现可用 v6 版本，官方测试版为 %s。")+"\n", tag)
				return g.confirm("安装测试版并跟随测试通道？", true)
			}
			installUI.ManualTag = func() (string, error) {
				g.print("未能从官方发布页取得版本信息")
				return g.field("可手动输入版本号继续（如 v6.0.0，回车取消）", "", func(tag string) bool {
					if tag == "" {
						return true
					}
					return snell.ValidReleaseTag(tag)
				}, "版本号格式不合法")
			}
			installUI.StartFailure = func(ctx context.Context) {
				g.print("Snell 未能正常启动，最近日志：")
				if s.control.Init == "systemd" {
					_ = s.control.Runner.Run(ctx, "journalctl", "-u", "snell", "-n", "20", "--no-pager")
				}
			}
			installUI.Recovery = func(firstInstall, recovered bool) {
				switch {
				case recovered && firstInstall:
					g.print("首次安装启动失败，已清理本次新增文件")
				case recovered:
					g.print("已恢复旧配置")
				default:
					g.print("Snell 恢复未完成，请根据日志排查")
				}
			}
			installUI.NewMajor = s.newMajor
			installUI.Resolved = func(tag, arch string) {
				fmt.Fprintf(s.out, "%s %s (linux-%s)\n", s.loc.T("将安装:"), tag, arch)
			}
		}
		install := func() (string, error) {
			return snell.Install(ctx, s.control, *tag, changes, values, installUI)
		}
		var version string
		var installErr error
		if guided {
			version, installErr = g.retryDownloads(ctx, install)
		} else {
			version, installErr = install()
		}
		if installErr != nil {
			return installErr
		}
		if version != "" {
			fmt.Fprintln(s.out, "Snell "+version)
		}
		if guided && version != "" {
			settings, err := snell.Settings()
			if err != nil {
				return err
			}
			if settings["SNELL_AUTO_UPDATE"] != "1" {
				effectiveChannel := firstValue(values["SNELL_CHANNEL"], firstValue(settings["SNELL_CHANNEL"], "beta"))
				if effectiveChannel == "beta" {
					g.print("提示：beta 通道在测试期可能包含破坏性协议变更，服务端自动升级后客户端需同步更新，否则会断连。")
					*auto, err = g.confirm("开启自动更新？（beta 通道默认不建议无人值守自动升级，可在「自动更新」中设为仅通知或仅正式版）", false)
				} else {
					*auto, err = g.confirm("开启自动更新？（每日检查本通道的 Snell v6 发布，启动失败自动回滚）", true)
				}
				if err != nil {
					return err
				}
			}
		}
		if *auto {
			if err := s.auto(ctx, []string{"on"}); err != nil {
				return err
			}
		}
		if guided && version != "" {
			maybeEnableScriptUpdates(ctx, g, s.control.Runner.Err, s.opts.AssumeYes)
			return s.printInstall(ctx, version)
		}
		return nil
	}
	if *tag != "" || *auto {
		return fmt.Errorf("release settings require snell install or snell auto")
	}
	switch action {
	case "reconfig":
		if _, err := snell.ConfigurePort(ctx, s.control, "edit", *targetPort, changes, values); err != nil {
			if s.interactive() && len(args) == 0 {
				unit := "snell"
				if *targetPort != 0 {
					if rows, rErr := snell.Listeners(); rErr == nil && len(rows) > 0 && rows[0].Port != *targetPort {
						unit = "snell-port@" + strconv.Itoa(*targetPort)
					}
				}
				return (guide{s.out, s.ui, s.loc}).serviceFailure(err, s.control, unit, "Snell 端口配置未能应用")
			}
			return err
		}
		if len(args) == 0 && s.interactive() {
			g := guide{s.out, s.ui, s.loc}
			g.print("配置已更新并重启", "客户端需要同步修改，新的配置行如下")
			return s.run("config", nil)
		}
		return nil
	case "add-port":
		if len(values) != 0 {
			return fmt.Errorf("client settings belong to snell reconfig")
		}
		addedPort, err := snell.ConfigurePort(ctx, s.control, "add", 0, changes, nil)
		if err != nil {
			if s.interactive() && len(args) == 0 {
				unit := "snell"
				if changes.Port > 0 {
					unit = "snell-port@" + strconv.Itoa(changes.Port)
				}
				return (guide{s.out, s.ui, s.loc}).serviceFailure(err, s.control, unit, "Snell 附加端口未能应用")
			}
			return err
		}
		if len(args) == 0 && s.interactive() {
			message := "已添加并监听"
			if s.control.Init == "none" {
				message = "已添加配置，未启动服务"
			}
			fmt.Fprintln(s.out, s.loc.T("端口"), addedPort, s.loc.T(message))
			guide{s.out, s.ui, s.loc}.print("查看配置 / Surge 节点配置行（全部端口）")
			return s.run("config", nil)
		}
		return nil
	}
	return nil
}

func (s snellCLI) readConfiguration(action string, targetPort *int, cfg *snell.Config, state map[string]string) error {
	g := guide{s.out, s.ui, s.loc}
	rows, err := snell.Listeners()
	if err != nil {
		return err
	}
	prior, err := snell.ReadListenerConfig(rows[0].Port)
	if err != nil {
		return err
	}
	w := portalWizard{guide: g, v: make(map[string]string)}
	modes := []choice{{"default", "default"}, {"unshaped", "unshaped"}, {"unsafe-raw", "unsafe-raw（明文，仅可信内网）"}}
	dns := []choice{{"default", "default"}, {"prefer-ipv4", "prefer-ipv4"}, {"prefer-ipv6", "prefer-ipv6"}, {"ipv4-only", "ipv4-only"}, {"ipv6-only", "ipv6-only"}}
	if action == "add-port" {
		g.heading("新增 Snell 端口配置")
		g.print("现有端口配置：")
		if err := s.showPorts(); err != nil {
			return err
		}
		g.print("新端口使用独立的 PSK 与 mode，和现有端口互不影响（可以给不同设备 / 不同用途各用一份）")
		w.field("port", "本机监听端口 (1-65535)", "", validPort, "端口不合法")
		w.secret("psk", "PSK（回车自动生成 32-48 位随机串；自定义需 12-255 位，仅限字母、数字、- 和 _）:",
			func(value string) bool { return value == "" || snell.ValidPSK(value) }, "PSK 不符合要求")
		w.choose("mode", "传输模式", "default", modes...)
		if w.v["mode"] == "unsafe-raw" {
			if !w.confirm("unsafe-raw 为明文传输，确认？", false) {
				w.v["mode"] = "default"
			} else {
				w.v["listen-host"] = "127.0.0.1"
			}
		}
		w.choose("dns", "出站 DNS 地址族偏好 dns-ip-preference：", firstValue(prior.DNS, "default"), dns...)
		w.field("dns-servers", "自定义上游 DNS（可选，逗号分隔 IP，回车跳过）", "",
			func(v string) bool { return v == "" || snell.ValidDNSServers(v) }, "DNS 服务器 IP 格式不合法")
		w.field("egress-interface", "指定出口网卡 egress-interface（可选，回车跳过）", "",
			func(v string) bool { return v == "" || snell.ValidEgressInterface(v) }, "网卡名称不合法")
	} else {
		g.heading("修改端口配置（端口 / PSK / 监听地址 / mode / DNS / 出口网卡 / 客户端导出）")
		if len(rows) > 1 {
			choices := make([]choice, 0, len(rows))
			for _, row := range rows {
				label := fmt.Sprintf("附加端口 %d · mode=%s", row.Port, row.Mode)
				if row.Primary {
					label = fmt.Sprintf("主端口 %d · mode=%s", row.Port, row.Mode)
				}
				choices = append(choices, choice{strconv.Itoa(row.Port), label})
			}
			picked, err := g.choose("选择要修改的监听端口", strconv.Itoa(rows[0].Port), choices...)
			if err != nil {
				return err
			}
			p, _ := strconv.Atoi(picked)
			*targetPort = p
			prior, err = snell.ReadListenerConfig(p)
			if err != nil {
				return err
			}
		} else {
			*targetPort = rows[0].Port
		}
		fmt.Fprintf(s.out, "%s %d · listen=%s · mode=%s · dns-pref=%s\n",
			s.loc.T("当前状态:"), prior.Port, firstValue(prior.ListenHost, "wildcard"), prior.Mode, prior.DNS)
		selection, err := g.choose("请选择修改项", "0",
			choice{"port", "修改监听端口"}, choice{"listen", "修改监听地址（默认全网或指定回环/私网 IP）"},
			choice{"new-key", "重新生成随机 PSK（同步轮换 v6 流量指纹）"}, choice{"key", "自定义 PSK"},
			choice{"mode", "修改传输模式"}, choice{"dns", "修改 DNS 地址族偏好（dns-ip-preference）"},
			choice{"dns-servers", "修改自定义上游 DNS（dns）"}, choice{"egress", "修改出口网卡（egress-interface）"},
			choice{"log-level", "切换日志级别（info / verbose）"},
			choice{"client", "修改节点名称 / 公网地址 / reuse / tfo（只影响 Surge 导出）"}, choice{"0", "返回"})
		if err != nil {
			return err
		}
		switch selection {
		case "port":
			w.field("port", "新的监听端口", "", validPort, "端口不合法")
		case "listen":
			w.field("listen-host", "监听地址（如 127.0.0.1，填 wildcard 恢复全网监听）", firstValue(prior.ListenHost, "wildcard"),
				snell.ValidListenHost, "监听地址格式不合法")
		case "new-key":
			cfg.GeneratePSK = true
		case "key":
			w.secret("psk", "新的 PSK（12-255 位，仅限字母、数字、- 和 _）:", snell.ValidPSK, "PSK 不符合要求")
		case "mode":
			w.choose("mode", "传输模式", firstValue(prior.Mode, "default"), modes...)
			if w.v["mode"] == "unsafe-raw" {
				if !w.confirm("unsafe-raw 为明文传输，确认？", false) {
					return errWizardCanceled
				}
				if w.confirm("将监听地址收紧为 127.0.0.1（强烈推荐）？", true) {
					w.v["listen-host"] = "127.0.0.1"
				} else {
					cfg.AllowPublicUnsafeRaw = true
				}
			}
		case "dns":
			w.choose("dns", "出站 DNS 地址族偏好 dns-ip-preference：", firstValue(prior.DNS, "default"), dns...)
		case "dns-servers":
			w.field("dns-servers", "上游 DNS IP（逗号分隔，填 - 清空恢复系统默认）", prior.DNSServers,
				func(v string) bool { return v == "-" || strings.EqualFold(v, "none") || snell.ValidDNSServers(v) }, "DNS 服务器 IP 格式不合法")
		case "egress":
			w.field("egress-interface", "出口网卡名称（填 - 清空恢复默认路由）", prior.EgressInterface,
				func(v string) bool { return v == "-" || strings.EqualFold(v, "none") || snell.ValidEgressInterface(v) }, "网卡名称不合法")
		case "log-level":
			current, _ := snell.Settings()
			w.choose("log-level", "Snell 日志级别（排障时可临时切 verbose，排查完建议切回 info）", firstValue(current["SNELL_LOG_LEVEL"], "info"),
				choice{"info", "info - 常规日志（默认）"}, choice{"verbose", "verbose - 详细排障日志（含 broken pipe 与 DNS 细节）"})
			state["SNELL_LOG_LEVEL"] = w.v["log-level"]
		case "client":
			current, err := snell.Settings()
			if err != nil {
				return err
			}
			w.field("host", "公网地址", current["SNELL_PUBLIC_HOST"],
				func(s string) bool { return s == "" || config.IsSafeHost(s) }, "地址格式不合法，未修改")
			w.field("name", "节点名称", firstValue(current["SNELL_NODE_NAME"], "Snell-v6"),
				snell.ValidNodeName, "名称格式不合法，未修改")
			w.choose("reuse", "Surge 客户端 reuse", firstValue(current["SNELL_REUSE"], "true"),
				choice{"true", "true - 启用连接复用（默认）"}, choice{"false", "false - 关闭连接复用"})
			w.choose("tfo", "Surge 客户端 tfo（公网易丢包，默认关闭）", firstValue(current["SNELL_TFO"], "false"),
				choice{"false", "false - 不输出 tfo（默认）"}, choice{"true", "true - 输出 tfo=true"})
			state["SNELL_PUBLIC_HOST"], state["SNELL_NODE_NAME"] = w.v["host"], w.v["name"]
			state["SNELL_REUSE"], state["SNELL_TFO"] = w.v["reuse"], w.v["tfo"]
		case "0":
			return errWizardCanceled
		}
	}
	cfg.Port, _ = strconv.Atoi(w.v["port"])
	cfg.ListenHost = w.v["listen-host"]
	cfg.PSK, cfg.Mode, cfg.DNS = w.v["psk"], w.v["mode"], w.v["dns"]
	cfg.DNSServers, cfg.EgressInterface = w.v["dns-servers"], w.v["egress-interface"]
	return w.err
}

func (s snellCLI) auto(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: adam snell auto [on|off|stable|beta|all|stable-only|notify-only]")
	}
	action := "toggle"
	if len(args) == 1 {
		action = args[0]
	} else if s.interactive() {
		g := guide{s.out, s.ui, s.loc}
		state, err := snell.Settings()
		if err != nil {
			return err
		}
		fmt.Fprintln(s.out, s.loc.T("自动更新 :"), s.loc.T(onOff(state["SNELL_AUTO_UPDATE"] == "1")),
			s.loc.T("版本通道 :"), firstValue(state["SNELL_CHANNEL"], "beta"),
			s.loc.T("更新策略 :"), firstValue(state["SNELL_AUTO_UPDATE_POLICY"], "all"))
		action, err = g.choose("自动更新", "0",
			choice{"on", "开启自动更新"}, choice{"off", "关闭自动更新"},
			choice{"beta", "beta - 跟随测试版和正式版"}, choice{"stable", "stable - 仅跟随正式版"},
			choice{"all", "策略 all - 通道内自动升级（测试版需客户端同步升级）"},
			choice{"stable-only", "策略 stable-only - 仅自动升级正式版（跳过测试版自动重启）"},
			choice{"notify-only", "策略 notify-only - 仅检查并记录提醒，不自动重启升级"},
			choice{"0", "返回"})
		if err != nil || action == "0" {
			return err
		}
	}
	switch action {
	case "stable", "beta":
		return snell.ChangeSettings(ctx, map[string]string{"SNELL_CHANNEL": action})
	case "all", "stable-only", "notify-only":
		return snell.ChangeSettings(ctx, map[string]string{"SNELL_AUTO_UPDATE_POLICY": action})
	case "on", "off", "toggle":
		if handleMaintenanceSettings([]string{"setting", "snell", action}, s.out, s.control.Runner.Err, s.opts, s.loc) != 0 {
			return fmt.Errorf("could not change scheduled Snell updates")
		}
		if s.interactive() {
			state, err := snell.Settings()
			if err != nil {
				return err
			}
			g := guide{s.out, s.ui, s.loc}
			if state["SNELL_AUTO_UPDATE"] == "1" {
				g.print("Snell 每日检查所选通道的新版本，启动失败会自动回滚", "查看更新记录：adam maintain-log")
			} else {
				g.print("已关闭 Snell 自动更新（保活巡检不受影响）")
			}
		}
		return nil
	default:
		return fmt.Errorf("usage: adam snell auto [on|off|stable|beta|all|stable-only|notify-only]")
	}
}

func (s snellCLI) logLevel(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: adam snell log-level [info|verbose]")
	}
	level := ""
	if len(args) == 1 {
		level = args[0]
	} else if s.interactive() {
		current, _ := snell.Settings()
		var err error
		level, err = (guide{s.out, s.ui, s.loc}).choose("Snell 日志级别", firstValue(current["SNELL_LOG_LEVEL"], "info"),
			choice{"info", "info - 常规日志（默认）"}, choice{"verbose", "verbose - 详细排障日志"})
		if err != nil {
			return err
		}
	} else {
		return fmt.Errorf("usage: adam snell log-level [info|verbose]")
	}
	if level != "info" && level != "verbose" {
		return fmt.Errorf("usage: adam snell log-level [info|verbose]")
	}
	_, err := snell.ConfigurePort(ctx, s.control, "edit", 0, snell.Config{}, map[string]string{"SNELL_LOG_LEVEL": level})
	if err == nil && s.interactive() {
		fmt.Fprintln(s.out, s.loc.T("Snell 日志级别已切换为:"), level)
	}
	return err
}

func (s snellCLI) showPorts() error {
	rows, err := snell.Listeners()
	if err != nil {
		return err
	}
	for i, row := range rows {
		label := s.loc.T("附加端口")
		if row.Primary {
			label = s.loc.T("主端口")
		}
		extra := ""
		if row.ListenHost != "" {
			extra += "  listen " + row.ListenHost
		}
		if row.DNSServers != "" {
			extra += "  dns-servers " + row.DNSServers
		}
		if row.EgressInterface != "" {
			extra += "  egress " + row.EgressInterface
		}
		fmt.Fprintf(s.out, "%d) %s %d  mode %s  dns %s%s\n", i+1, label, row.Port, row.Mode, row.DNS, extra)
	}
	return nil
}

func (s snellCLI) deletePort(ctx context.Context, args []string) error {
	rows, err := snell.Listeners()
	if err != nil {
		if s.interactive() && !exists(snellConfigPath) {
			return fmt.Errorf("%s: %w", s.loc.T("没有找到任何端口配置"), err)
		}
		return err
	}
	if len(args) > 1 {
		return fmt.Errorf("usage: adam snell del-port [port]")
	}
	g := guide{s.out, s.ui, s.loc}
	if s.interactive() {
		g.heading("删除 Snell 端口配置")
	}
	var target int
	if len(args) == 1 {
		target, err = strconv.Atoi(args[0])
		if err != nil {
			return err
		}
	} else {
		if !s.interactive() {
			return fmt.Errorf("snell del-port requires a port")
		}
		if err := s.showPorts(); err != nil {
			return err
		}
		ans, err := s.ui.Line(s.loc.T("输入要删除的序号（回车取消）:") + " ")
		if err != nil || ans == "" {
			return err
		}
		index, err := strconv.Atoi(ans)
		if err != nil || index < 1 || index > len(rows) {
			return fmt.Errorf("invalid Snell listener number")
		}
		target = rows[index-1].Port
	}
	match := slices.IndexFunc(rows, func(row snell.Listener) bool { return row.Port == target })
	if s.interactive() {
		if match < 0 {
			if err := s.showPorts(); err != nil {
				return err
			}
			return fmt.Errorf("%s", s.loc.T("选定端口不在上述 Snell 配置中"))
		}
		if len(rows) == 1 {
			fmt.Fprintln(s.out, s.loc.T("端口"), target, s.loc.T("是唯一的一份配置，删除它等于卸载 Snell"))
			return s.uninstall(ctx)
		}
	}
	if !s.opts.AssumeYes {
		if !s.interactive() {
			return fmt.Errorf("snell del-port requires confirmation")
		}
		label := "确认删除附加端口"
		if rows[match].Primary {
			fmt.Fprintln(s.out, s.loc.T("端口"), target, s.loc.T("是主端口配置：删除后由附加端口"),
				rows[1].Port, s.loc.T("接替为主配置，原附加端口的端口号与 PSK 保持不变"))
			label = "确认删除主端口"
		}
		ok, err := g.confirm(s.loc.T(label)+" "+strconv.Itoa(target)+s.loc.T("的配置？（使用该端口的客户端将无法连接）"), false)
		if err != nil || !ok {
			if err == nil {
				g.print("已取消")
			}
			return err
		}
	}
	if len(rows) == 1 && rows[0].Port == target {
		return s.uninstall(ctx)
	}
	if err := snell.Configure(ctx, s.control, "delete", snell.Config{Port: target}, nil); err != nil {
		if s.interactive() {
			return g.serviceFailure(err, s.control, "snell", "Snell 端口删除失败")
		}
		return err
	}
	if s.interactive() {
		fmt.Fprintln(s.out, s.loc.T("端口"), target, s.loc.T("的配置已删除"))
		g.print("剩余端口配置：")
		return s.showPorts()
	}
	return nil
}

func (s snellCLI) uninstall(ctx context.Context) error {
	g := guide{s.out, s.ui, s.loc}
	if !componentPresent(s.control.Init, "snell", snell.Binary, "/etc/systemd/system/snell.service") {
		g.print("未检测到 Snell 安装")
		return nil
	}
	before := ports.Collect(ports.Discover(ctx, ""))
	var specs []string
	publicBefore := ports.Registry{}
	for _, item := range before.Entries {
		if item.Service == "snell" {
			specs = append(specs, strconv.Itoa(item.Port))
		}
		if !(item.Service == "snell" && item.LocalOnly) {
			publicBefore.Entries = append(publicBefore.Entries, item)
		}
	}
	label := s.loc.T("确认卸载 Snell（全部端口配置:") + " " + firstValue(strings.Join(specs, " "), s.loc.T("无")) + s.loc.T("）？")
	ok, err := s.opts.confirmUninstall(s.ui, s.loc, s.out, label+" [y/N]: ")
	if err != nil || !ok {
		return err
	}
	if err := snell.Uninstall(ctx, s.control, false); err != nil {
		return err
	}
	if err := g.removeFirewall(ctx, s.control, publicBefore, "snell", "同时删除防火墙里 Snell 端口的放行规则（"); err != nil {
		return err
	}
	purge, err := g.confirmRemoval(s.loc.T("同时删除配置目录")+" /etc/snell"+s.loc.T("（含 PSK）？"), false)
	if err != nil {
		return err
	}
	if purge {
		if err := snell.Uninstall(ctx, s.control, true); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(s.out, s.loc.T("已保留"), "/etc/snell"+s.loc.T("，重装时可直接沿用端口和 PSK（附加端口也会一并恢复）"))
	}
	g.print("Snell 已卸载")
	return nil
}

func (s snellCLI) ask(label string) (bool, error) {
	response, err := s.ui.Line(s.loc.T(label) + " [y/N]: ")
	return yes(response), err
}

func (s snellCLI) interactive() bool {
	return s.ui.IsTerminal() && !s.opts.NonInteractive
}

func (s snellCLI) menu() error {
	if !s.interactive() {
		return fmt.Errorf("usage: adam snell [install|update|config|reconfig|ports|add-port|del-port|status|health|repair|logs|restart|auto|uninstall]")
	}
	items := []struct{ command, label string }{
		{"install", "安装 Snell"},
		{"update", "检查并更新到官方最新版"},
		{"config", "查看配置 / Surge 节点配置行（全部端口）"},
		{"reconfig", "修改端口配置（主/附加端口 / PSK / 监听 / mode / DNS / 日志）"},
		{"add-port", "新增 Snell 端口配置"},
		{"del-port", "删除 Snell 端口配置"},
		{"auto", "自动更新"},
		{"health", "健康检查（只检测）"},
		{"repair", "一键修复（单元 / 保留端口 / 防火墙 / 保活定时器）"},
		{"status", "服务状态"},
		{"logs", "实时日志"},
		{"restart", "重启服务"},
		{"uninstall", "卸载"},
	}
	for {
		g := guide{s.out, s.ui, s.loc}
		g.menuHeading("Snell v6 管理")
		rows, _ := snell.Listeners()
		status := "not-installed"
		if exists(snell.Binary) {
			status = "inactive"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if s.control.Control(ctx, "is-active", "snell") == nil {
				status = "active"
			}
			cancel()
		}
		fmt.Fprintf(s.out, "  %s %s · %s · %d %s\n", s.loc.T("当前状态:"), menuState(s.loc, status),
			firstValue(menuVersion("/etc/snell/version.txt"), s.loc.T("版本未知")), len(rows), s.loc.T("个端口"))
		g.print(menuDivider)
		for i, item := range items {
			label := s.loc.T(item.label)
			if item.command == "auto" {
				label += preferenceStatus(s.loc, "snell")
			}
			fmt.Fprintf(s.out, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(s.out, "  0) "+s.loc.T("返回主菜单"))
		ans, err := s.ui.Line(s.loc.T("请选择") + " [0-13]: ")
		if err == io.EOF || ans == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		i, err := strconv.Atoi(ans)
		if err == nil && i >= 1 && i <= len(items) {
			if err := s.run(items[i-1].command, nil); err != nil {
				fmt.Fprintln(s.control.Runner.Err, err)
			}
			if err := g.pause(); err != nil {
				return nil
			}
		} else {
			g.print("无效选择")
		}
	}
}
