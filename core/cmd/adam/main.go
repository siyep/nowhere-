package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/apply"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	CoreVersion     = "9.5-core"
	TargetNWVersion = "v3.6.1"
)

type cliOpts struct {
	Lang           string
	AssumeYes      bool
	NonInteractive bool
	Args           []string
	ui             *prompt.Prompter
	menuLanguage   bool
	remoteRestore  bool
	migrating      bool
}

func parseGlobalFlags(argv []string) (cliOpts, error) {
	o := cliOpts{AssumeYes: os.Getenv("ADAM_ASSUME_YES") == "1", NonInteractive: os.Getenv("ADAM_NON_INTERACTIVE") == "1"}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--lang":
			if i+1 >= len(argv) {
				return o, fmt.Errorf("missing value for --lang (expected zh or en)")
			}
			i++
			o.Lang = argv[i]
		case strings.HasPrefix(a, "--lang="):
			o.Lang = strings.TrimPrefix(a, "--lang=")
		case a == "--yes" || a == "-y":
			o.AssumeYes = true
		case a == "--non-interactive":
			o.NonInteractive = true
		case a == "--":
			o.Args = append(o.Args, argv[i+1:]...)
			return o, nil
		default:
			o.Args = append(o.Args, a)
		}
	}
	return o, nil
}

func run(argv []string, stdout, stderr io.Writer) int {
	opts, err := parseGlobalFlags(argv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	langFile := languageFile()
	loc := i18n.Localizer{
		Lang: i18n.ResolveLang(opts.Lang, os.Getenv("ADAM_LANG"), langFile),
	}

	opts.ui = prompt.New(os.Stdin, stderr)
	return dispatch(opts, langFile, loc, stdout, stderr)
}

func languageFile() string {
	return firstValue(os.Getenv("ADAM_LANG_FILE"), i18n.DefaultLangFile)
}

func dispatch(opts cliOpts, langFile string, loc i18n.Localizer, stdout, stderr io.Writer) int {
	if len(opts.Args) == 0 {
		if opts.NonInteractive || !opts.ui.IsTerminal() {
			printUsage(stdout, loc)
			return 0
		}
		return topMenu(opts, langFile, loc, stdout, stderr)
	}
	action, rest := opts.Args[0], opts.Args[1:]
	if (action == "status" || action == "zt") && (slices.Contains(rest, "--json") || slices.Contains(rest, "-j")) {
		rep := doctor.Collect(doctor.Options{CoreVersion: CoreVersion, RootPrefix: os.Getenv("ADAM_ROOT_PREFIX")})
		if json.NewEncoder(stdout).Encode(struct {
			MinDays      *int                  `json:"cert_min_days_left"`
			Schema       int                   `json:"schema_version"`
			Version      string                `json:"script_version"`
			Certificates []doctor.Certificate  `json:"certificates"`
			Services     doctor.ServicesReport `json:"services"`
		}{rep.MinDays, rep.SchemaVersion, CoreVersion, rep.Certificates, rep.Services}) != nil {
			return 1
		}
		return 0
	}

	if (action == "maintain" || action == "watchdog") && len(rest) == 1 && rest[0] == "--scheduled" {
		return handleMaintenanceJob(action, io.Discard, io.Discard)
	}

	switch action {
	case "--version", "-V":
		fmt.Fprintf(stdout, "adam-core %s\n", CoreVersion)
		return 0

	case "help", "-h", "--help":
		printUsage(stdout, loc)
		return 0

	case "menu":
		return topMenu(opts, langFile, loc, stdout, stderr)
	case "integrity":
		return integrityCommand(rest, stdout)
	case "fleet":
		if len(rest) > 0 && rest[0] == "relink" {
			return relinkCommand(rest[1:], stdout, opts)
		}
		if len(rest) == 1 && rest[0] == "_relink" {
			return remoteRelink(opts)
		}
		if len(rest) > 0 && (rest[0] == "audit" || rest[0] == "upgrade" && slices.ContainsFunc(rest, func(a string) bool {
			return a == "--core" || strings.HasPrefix(a, "--core=") || a == "--version" || a == "--json" || a == "--dry-run" || a == "--canary-node"
		})) {
			return fleetOps(rest, stdout, opts)
		}
		if err := fleetCommand(guide{stdout, opts.prompter(stderr), loc}, opts, rest); err != nil {
			fmt.Fprintln(stderr, err)
			return restoreExit(err)
		}
		return 0
	case "core":
		if err := coreCommand(guide{stdout, opts.prompter(stderr), loc}, opts, rest); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case "uninstall-script":
		_, code := handleUninstallScript(rest, opts, loc, stdout, stderr)
		return code
	case "script":
		return scriptMenu(opts, langFile, &loc, stdout, stderr)
	case "update-script", "install-core", "internal-release":
		return handleCoreUpdate(action, rest, stdout, stderr, opts, loc)
	case "shortcuts":
		return installShortcuts(rest, stdout, stderr, opts, loc)
	case "auto", "maint":
		return handleMaintenanceSettings(append([]string{"menu"}, rest...), stdout, stderr, opts, loc)
	case "notify":
		if len(rest) > 0 && (rest[0] == "status" || rest[0] == "test" && slices.Contains(rest, "--json")) {
			return eventCommand(rest, stdout)
		}
		return notificationMenu(opts, stdout, stderr, loc, rest)
	case "snell-autoupdate":
		return handleSnellAutoUpdate(stdout, stderr)
	case "status", "config", "reconfig", "restart", "version", "logs", "install", "install-egress",
		"update", "select-version", "rollback", "fingerprint", "probe", "migrate-tls2", "uninstall":
		return handleNowhere(opts.Args, stdout, stderr, opts, loc)
	case "zt", "pz", "cxpz", "cq":
		return handleNowhere(append([]string{shortcutAction(action)}, rest...), stdout, stderr, opts, loc)

	case "lang":
		if len(rest) == 0 {
			fmt.Fprintf(stdout, "%s %s\n", loc.T("当前语言:"), loc.Lang)
			return 0
		}
		got, err := i18n.SetLang(langFile, rest[0])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		loc.Lang = got
		fmt.Fprintf(stdout, "%s %s\n", loc.T("语言已切换为"), got)
		return 0

	case "generate-key":
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, hex.EncodeToString(b[:]))
		fmt.Fprintln(stdout, loc.T("说明：32 位小写十六进制 Nowhere v3 (NW3) 共享密钥（16 字节 CSPRNG），Portal / Vector / Egress / Anywhere 四端须填完全相同的值。"))
		return 0

	case "caps":
		caps := service.DetectCapabilities("", os.Getenv("SVC_INIT_OVERRIDE"))
		if len(rest) > 0 && rest[0] == "--json" {
			enc, _ := json.MarshalIndent(caps, "", "  ")
			fmt.Fprintln(stdout, string(enc))
			return 0
		}
		fmt.Fprintf(stdout, "distro=%s\npkg_mgr=%s\ninit=%s\nfirewall=%s\nscheduler=%s\nvirt=%s\nxanmod=%t\nip_local_reserved_ports=%t\n",
			caps.Distro, caps.PkgMgr, caps.Init, caps.Firewall, caps.Scheduler, caps.Virt, caps.XanModSupported, caps.ReservedPortsRW)
		return 0

	case "doctor":
		asJSON := slices.Contains(rest, "--json") || slices.Contains(rest, "-j")
		rep := doctor.Collect(doctor.Options{
			CoreVersion:      CoreVersion,
			TargetNWVersion:  TargetNWVersion,
			Lang:             loc.Lang,
			RootPrefix:       os.Getenv("ADAM_ROOT_PREFIX"),
			InspectListeners: !asJSON,
		})
		if os.Getenv("ADAM_ROOT_PREFIX") == "" {
			if slices.Contains(rest, "--smoke") {
				if !asJSON {
					return 2
				}
				return output(stdout, rep.Smoke(), 0)
			}
			rep.CheckNetwork(slices.Contains(rest, "--nearby"))
		}
		if asJSON {
			js, err := rep.ToJSON()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprint(stdout, js)
			return 0
		}
		ui := opts.prompter(stderr)
		if ui.IsTerminal() && !opts.NonInteractive && os.Getenv("ADAM_ROOT_PREFIX") == "" {
			guide{stdout, ui, loc}.doctor(rep)
		} else {
			printDoctorText(stdout, rep, loc)
		}
		for i, ip := range rep.ExitIPs {
			fmt.Fprintf(stdout, "Xray #%d IP=%s\n", i+1, ip)
		}
		for _, d := range rep.Reality {
			fmt.Fprintf(stdout, "REALITY :%d TLS1.3=%t H2=%t %s=%t HTTP=%d %s=%t %dms alt=%t\n", d.Port, d.TLS13, d.H2, loc.T("证书有效"), d.Valid, d.HTTP, loc.T("重定向"), d.Redirect, d.Millis, d.Alternate)
		}
		for _, b := range rep.Realm {
			fmt.Fprintf(stdout, "Realm :%d TCP=%t RTT=%dms\n", b.Port, b.Reachable, b.RTT)
		}
		return 0

	case "tune":
		return handleTuning(rest, stdout, stderr, opts, loc)

	case "fw", "firewall":
		return handleFirewall(rest, stdout, stderr, opts, loc)

	case "cert-status":
		if len(rest) == 0 {
			return handleNowhere([]string{"cert-status"}, stdout, stderr, opts, loc)
		}
		return handleCerts(action, rest, stdout, stderr, opts, loc)
	case "certs":
		return handleCerts(action, rest, stdout, stderr, opts, loc)

	case "maintain":
		if len(rest) > 0 && slices.Contains([]string{"menu", "setting", "github-token", "notify", "run-now"}, rest[0]) {
			return handleMaintenanceSettings(rest, stdout, stderr, opts, loc)
		}
		if len(rest) > 0 && rest[0] == "timers" {
			return handleMaintenanceTimers(rest[1:], stdout, stderr, opts, loc)
		}
		if len(rest) == 1 && (rest[0] == "notify-test" || rest[0] == "cert-check") {
			return handleMaintenanceAlerts(rest[0], stdout, stderr)
		}
		if len(rest) == 0 {
			return handleMaintenanceJob("maintain", stdout, stderr)
		}
		fmt.Fprintf(stderr, "unknown %s command %q\n", action, rest[0])
		return 1

	case "nowhere":
		return handleNowhere(rest, stdout, stderr, opts, loc)

	case "xray":
		return handleXray(rest, stdout, stderr, opts, loc)

	case "snell":
		return handleSnell(rest, stdout, stderr, opts, loc)

	case "tunnel":
		return handleProxy(true, rest, stdout, stderr, opts, loc)

	case "realm", "pf":
		return handleRealm(rest, stdout, stderr, opts, loc)

	case "caddy", "proxy":
		return handleProxy(false, rest, stdout, stderr, opts, loc)

	case "run-nowhere":
		if len(rest) != 1 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
			fmt.Fprintln(stderr, "invalid Nowhere service invocation")
			return 1
		}
		if err := nowhere.Run(rest[0]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0

	case "run-tunnel":
		if len(rest) != 1 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
			fmt.Fprintln(stderr, "invalid Cloudflare Tunnel service invocation")
			return 1
		}
		if err := proxy.RunTunnel(rest[0]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0

	case "watchdog", "repair", "nowhere-repair":
		if !opts.NonInteractive && opts.prompter(stderr).IsTerminal() {
			return runMaintenanceJob(action, stdout, stderr, &loc)
		}
		return handleMaintenanceJob(action, stdout, stderr)

	case "export":
		if len(rest) > 0 && rest[0] == "render" {
			return renderCommand(rest[1:], stdout)
		}
		return handleClientExport(rest, stdout, stderr, opts, loc)

	case "maintain-log":
		return handleMaintenanceLog(stdout, stderr, loc)

	case "log-cleanup":
		return handleLogCleanup(stdout, stderr, opts, loc)

	case "ports":
		return handlePorts(rest, stdout, stderr, loc)

	case "f2b", "fail2ban":
		return handleFail2ban(rest, stdout, stderr, opts, loc)

	case "apply":
		return handleApply(rest, stdout, stderr, loc)

	case "restore":
		return handleRestore(rest, stdout, stderr, opts, loc)

	case "backup":
		return handleBackup(rest, stdout, stderr, opts, loc)

	default:
		fmt.Fprintf(stderr, "unknown Adam command %q\n", action)
		return 1
	}
}

func printDoctorText(w io.Writer, rep doctor.Report, loc i18n.Localizer) {
	fmt.Fprintf(w, "=== %s (adam-core %s) ===\n", loc.T("一键诊断"), rep.ScriptVersion)
	fmt.Fprintf(w, "host=%s lang=%s ntp=%s disk_mb=%d firewall=%s perm_issues=%d\n",
		rep.Hostname, rep.Lang, rep.NTPSync, rep.DiskAvailMB, rep.Firewall, rep.PermIssueCount)
	fmt.Fprintf(w, "%s watchdog=%s maintain=%s\n", loc.T("定时任务:"), rep.Timers.Watchdog, rep.Timers.Maintain)
	printMemoryChecks(w, loc, rep.Memory)
	fmt.Fprintln(w, loc.T("服务状态:"))
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%-5t role=%s\n",
		"nowhere", rep.Services.Nowhere.State, rep.Services.Nowhere.Installed, rep.Services.Nowhere.Role)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"snell", rep.Services.Snell.State, rep.Services.Snell.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%-5t nodes=%d\n",
		"xray", rep.Services.Xray.State, rep.Services.Xray.Installed, rep.Services.Xray.Nodes)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"realm", rep.Services.Realm.State, rep.Services.Realm.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"caddy", rep.Services.Caddy.State, rep.Services.Caddy.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"cloudflared", rep.Services.Cloudflared.State, rep.Services.Cloudflared.Installed)
	if len(rep.Listeners) != 0 {
		fmt.Fprintln(w, loc.T("监听端口（ss）："))
		for _, entry := range rep.Listeners {
			fmt.Fprintf(w, "  %-12s %s\n", entry.Service, entry.Spec())
		}
	}
	if rep.PermIssueCount > 0 {
		fmt.Fprintln(w, loc.T("权限告警项:"))
		for _, p := range rep.PermIssues {
			fmt.Fprintf(w, "  - %s\n", p)
		}
	}
}

func handlePorts(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	ctx := context.Background()
	root := os.Getenv("ADAM_ROOT_PREFIX")
	var syncDryRun bool
	if sub == "sync" {
		syncDryRun = len(args) == 2 && args[1] == "--dry-run"
		if len(args) != 1 && !syncDryRun {
			fmt.Fprintln(stderr, "usage: adam ports sync [--dry-run]")
			return 1
		}
		if !syncDryRun {
			if root != "" || os.Geteuid() != 0 {
				fmt.Fprintln(stderr, "ports sync requires root on the live host; use --dry-run to inspect the plan")
				return 1
			}
			lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
			cancel()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			defer lease.Close()
		}
	}
	paths := ports.Discover(ctx, root)
	if dir := os.Getenv("ADAM_NOWHERE_DIR"); dir != "" {
		paths.NowhereEnv = filepath.Join(dir, "nowhere.env")
		paths.NowhereRole = filepath.Join(dir, "role")
	}
	if dir := os.Getenv("ADAM_SNELL_DIR"); dir != "" {
		paths.SnellConf = filepath.Join(dir, "snell-server.conf")
		paths.SnellPortDir = filepath.Join(dir, "ports")
	}
	reg := ports.Collect(paths)

	switch sub {
	case "list":
		fmt.Fprintf(stdout, "%-12s %s\n", "SERVICE", "PORT/PROTO")
		for _, e := range reg.Entries {
			fmt.Fprintf(stdout, "%-12s %s\n", e.Service, e.Spec())
		}
		return 0
	case "check":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: adam-core ports check <port[/proto]>")
			return 1
		}
		port, proto, err := ports.ParseSpec(args[1])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if owner, conflict := reg.CheckConflict(port, proto, ""); conflict {
			fmt.Fprintf(stderr, "conflict: %d/%s owned by %s\n", port, proto, owner)
			return 1
		}
		inUse, err := ports.Listening(ctx, root, port, proto)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if inUse {
			fmt.Fprintf(stderr, "conflict: %d/%s is already listening\n", port, proto)
			return 1
		}
		fmt.Fprintf(stdout, "%s %d/%s\n", loc.T("端口可用，无冲突:"), port, proto)
		return 0
	case "sync":
		backend := os.Getenv("PORT_REG_FW_BACKEND")
		if backend == "" {
			backend = service.DetectFirewall()
		}
		if syncDryRun {
			commands, err := reg.BuildSyncCommands(backend)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			for _, args := range commands {
				fmt.Fprintln(stdout, strings.Join(args, " "))
			}
			return 0
		}
		if err := reg.Sync(ctx, backend); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, loc.T("已完成统一端口注册表与防火墙/保留端口同步"))
		return 0
	default:
		fmt.Fprintln(stderr, "usage: adam ports list|check <port[/proto]>|sync [--dry-run]")
		return 1
	}
}

func handleApply(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	var profile string
	var dryRun, useEnv bool
	for _, a := range args {
		switch a {
		case "--help", "-h":
			fmt.Fprintln(stdout, "usage: adam apply <profile.env|--env> [--dry-run]")
			return 0
		case "--dry-run":
			dryRun = true
		case "--env":
			useEnv = true
		default:
			if profile != "" || strings.HasPrefix(a, "-") {
				fmt.Fprintln(stderr, "usage: adam apply <profile.env|--env> [--dry-run]")
				return 1
			}
			profile = a
		}
	}
	var kv map[string]string
	var err error
	if useEnv {
		if profile != "" {
			fmt.Fprintln(stderr, "choose a profile file or --env")
			return 1
		}
		kv, err = apply.ParseProfileEnv()
	} else {
		if profile == "" {
			fmt.Fprintln(stderr, "usage: adam-core apply <profile.env|--env> [--dry-run]")
			return 1
		}
		kv, err = apply.ParseProfileFile(profile)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	paths := apply.DefaultPaths()
	paths.InitOverride = os.Getenv("SVC_INIT_OVERRIDE")
	if root := os.Getenv("ADAM_ROOT_PREFIX"); root != "" {
		root, err := isolatedRoot(root)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		paths = apply.TargetPaths{
			RootPrefix:        root,
			NowhereDir:        filepath.Join(root, "etc/nowhere"),
			NowhereBin:        filepath.Join(root, "usr/local/bin/nowhere"),
			SnellDir:          filepath.Join(root, "etc/snell"),
			SnellBin:          filepath.Join(root, "usr/local/bin/snell-server"),
			MaintDir:          filepath.Join(root, "etc/adam"),
			UnitDir:           filepath.Join(root, "etc/systemd/system"),
			ReservedPortsFile: filepath.Join(root, "etc/sysctl.d/99-adam-reserved-ports.conf"),
			InitOverride:      os.Getenv("SVC_INIT_OVERRIDE"),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	actions, err := apply.Execute(ctx, execx.Runner{Out: stdout, Err: stderr}, kv, paths, dryRun)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "=== %s ===\n", loc.T("声明式配置应用"))
	for _, act := range actions {
		fmt.Fprintf(stdout, "  - %s\n", act)
	}
	if dryRun {
		fmt.Fprintln(stdout, loc.T("预演校验通过（未做任何修改）"))
	} else if paths.RootPrefix != "" {
		fmt.Fprintln(stdout, "Sandbox configuration staged. Service activation and firewall changes require live apply.")
	} else {
		fmt.Fprintln(stdout, loc.T("声明式配置全部应用完成"))
	}
	return 0
}

func printUsage(w io.Writer, loc i18n.Localizer) {
	fmt.Fprintf(w, "%s: adam [--lang zh|en] [--yes|-y] [--non-interactive] [%s]\n\n", loc.T("用法"), loc.T("命令"))
	fmt.Fprintln(w, loc.T("全局选项:"))
	fmt.Fprintf(w, "  %-26s %s\n", "--lang zh|en", loc.T("指定本次运行界面语言（zh 或 en）"))
	fmt.Fprintf(w, "  %-26s %s\n", "--yes | -y", loc.T("自动确认非高风险交互提示"))
	fmt.Fprintf(w, "  %-26s %s\n", "--non-interactive", loc.T("以非交互模式运行"))
	fmt.Fprintf(w, "  %-26s %s\n", "--version | -V", loc.T("打印 adam-core 版本号"))
	fmt.Fprintf(w, "\n%s\n", loc.T("命令:"))
	fmt.Fprintf(w, "  %-46s %s\n", "menu", loc.T("打开交互式主菜单（直接输入 adam 也可打开）"))
	fmt.Fprintf(w, "  %-46s %s\n", "uninstall-script", loc.T("交互式卸载 Adam 和受管服务"))
	fmt.Fprintf(w, "  %-46s %s\n", "caps [--json]", loc.T("检测发行版、init 后端、防火墙与内核能力"))
	fmt.Fprintf(w, "  %-46s %s\n", "certs [list|check|sync|renew|issue]", loc.T("统一证书注册表与状态巡检"))
	fmt.Fprintf(w, "  %-46s %s\n", "cert-status [--json]", loc.T("证书状态与续期"))
	fmt.Fprintf(w, "  %-46s %s\n", "ports [list|check <spec>|sync [--dry-run]]", loc.T("统一 TCP/UDP 端口注册表与防火墙同步"))
	fmt.Fprintf(w, "  %-46s %s\n", "fw [list|status|allow|deny|on|off|sync]", loc.T("防火墙管理（ufw）"))
	fmt.Fprintf(w, "  %-46s %s\n", "apply <file|--env> [--dry-run]", loc.T("声明式无头部署（支持 KEY=VAL 或 KEY=\"VAL\" 配置档）"))
	fmt.Fprintf(w, "  %-46s %s\n", "doctor [--json]", loc.T("系统、服务与权限一键诊断"))
	fmt.Fprintf(w, "  %-46s %s\n", "tune memory status|apply|resize|remove [--json]", loc.T("内存优化"))
	fmt.Fprintf(w, "  %-46s %s\n", "core set|list|unlock|rollback <name>", loc.T("核心版本管理"))
	fmt.Fprintf(w, "  %-46s %s\n", "notify status|test --json", loc.T("告警推送设置"))
	fmt.Fprintf(w, "  %-46s %s\n", "integrity init|verify [--notify] --json", loc.T("完整性基线"))
	fmt.Fprintf(w, "  %-46s %s\n", "fleet audit|upgrade|relink --json", loc.T("漂移巡检与中转联动"))
	fmt.Fprintf(w, "  %-46s %s\n", "export render --all --out DIR --json", loc.T("离线聚合导出"))
	fmt.Fprintf(w, "  %-46s %s\n", "fleet list|status|doctor|upgrade|backup|export", loc.T("主节点管理及备份"))
	fmt.Fprintf(w, "  %-46s %s\n", "restore <file> [--new-ip IP] [--validate-only] [--root <d>]", loc.T("C1/C2 加固归档安全校验与恢复"))
	fmt.Fprintf(w, "  %-46s %s\n", "backup [--encrypt [--in <f> --out <f.enc>]]", loc.T("备份受管配置，也可加密已有归档"))
	fmt.Fprintf(w, "  %-46s %s\n", "lang [zh|en]", loc.T("查看或切换持久化界面语言"))
	fmt.Fprintf(w, "  %-46s %s\n", "generate-key", loc.T("生成 32 位十六进制 Nowhere v3 共享密钥"))
	fmt.Fprintf(w, "\n%s\n", loc.T("快捷命令 zt/pz/cxpz/cq 分别执行 status/config/reconfig/restart。"))
}

func main() {
	args := os.Args[1:]
	if action := shortcutAction(filepath.Base(os.Args[0])); action != "" {
		args = append([]string{action}, args...)
	}
	os.Exit(run(args, os.Stdout, os.Stderr))
}
