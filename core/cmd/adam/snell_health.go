package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/snell"
)

func (s snellCLI) health(ctx context.Context) error {
	g := guide{s.out, s.ui, s.loc}
	g.heading("Snell 健康检查")
	if !exists(snell.Binary) {
		return fmt.Errorf("%s", s.loc.T("未检测到 Snell 安装"))
	}
	problems := 0
	problem := func(message string) {
		problems++
		g.print("✗ " + message)
	}
	if s.control.Init != "none" {
		if s.control.Control(ctx, "is-active", "snell") == nil {
			g.print("服务运行中")
		} else {
			problem(s.loc.T("服务未运行"))
		}
		if s.control.Control(ctx, "is-enabled", "snell") == nil {
			g.print("已设为开机自启")
		} else {
			problem(s.loc.T("未设为开机自启"))
		}
	}
	listeners, err := snell.Listeners()
	if err != nil || len(listeners) == 0 {
		problem(s.loc.T("配置文件里读不到监听端口"))
	}
	ufwActive, firewalldActive := ports.ActiveFirewallBackends(ctx)
	fw := ports.Firewall{Runner: s.control.Runner, Output: s.out}
	var allowed func(int, string) bool
	if ufwActive {
		allowed, _ = fw.Allowed(ctx)
	}
	reserved, err := ports.KernelReservations()
	if err != nil {
		g.print("内核保留端口在当前容器/受限内核中只读，已跳过检查")
	}
	for _, listener := range listeners {
		port := listener.Port
		label := fmt.Sprintf("TCP %d", port)
		unit := "snell"
		if !listener.Primary {
			label = fmt.Sprintf("%s %d", s.loc.T("附加端口"), port)
			unit = "snell-port@" + strconv.Itoa(port)
		}
		confPath := snell.ListenerConfigPath(port, listener.Primary)
		if st, stErr := os.Lstat(confPath); stErr == nil && st.Mode().Perm()&0o007 != 0 {
			problem(fmt.Sprintf("%s 配置文件权限过宽 (%04o)，存在 PSK 泄露风险", label, st.Mode().Perm()))
		}
		if legacy, lErr := snell.LegacyKeysPresent(confPath); lErr == nil && len(legacy) > 0 {
			problem(fmt.Sprintf("%s 存在旧版遗留配置项 (%s)，建议重新保存配置清理", label, strings.Join(legacy, ", ")))
		}
		if listener.Mode == "unsafe-raw" && !snell.IsLoopbackOrPrivateListen(listener.Listen) {
			problem(fmt.Sprintf("%s 使用 unsafe-raw 明文模式但监听公网/通配符地址 (%s)", label, listener.Listen))
		}
		if listener.EgressInterface != "" {
			if _, ifErr := net.InterfaceByName(listener.EgressInterface); ifErr != nil {
				problem(fmt.Sprintf("%s 配置的出口网卡 %s 不存在", label, listener.EgressInterface))
			}
		}
		listening, _ := ports.Listening(ctx, "", port, "tcp")
		if listening && (listener.Primary || s.control.Init == "none" || s.control.Control(ctx, "is-active", unit) == nil) {
			fmt.Fprintln(s.out, label, s.loc.T("正在监听"))
			if strings.Contains(listener.Listen, "0.0.0.0:") && strings.Contains(listener.Listen, "[::]:") {
				if v4, v6, ok := snell.ListenFamilyStatus(ctx, port); ok {
					if !v4 || !v6 {
						problem(fmt.Sprintf("%s 双栈监听不完整（IPv4=%v, IPv6=%v）", label, v4, v6))
					}
				}
			}
		} else {
			problem(label + " " + s.loc.T("未运行或没有在监听"))
		}
		if reserved != nil && port >= 1024 {
			if reserved(port) {
				fmt.Fprintln(s.out, s.loc.T("端口"), port, s.loc.T("已加入内核保留端口"))
			} else {
				problem(label + " " + s.loc.T("未加入内核保留端口"))
			}
		}
		if snell.IsLoopbackOrPrivateListen(listener.Listen) {
			fmt.Fprintf(s.out, "%s %d/tcp %s\n", s.loc.T("端口"), port, s.loc.T("仅监听回环/私网地址，跳过公网防火墙放行检查"))
		} else if allowed == nil {
			if firewalldActive {
				fmt.Fprintf(s.out, "%s %d%s\n", s.loc.T("检测到 firewalld 运行中（请确认已放行"), port, s.loc.T("/tcp，或执行一键修复同步规则）"))
			} else {
				fmt.Fprintf(s.out, "%s %d%s\n", s.loc.T("本机防火墙未启用（如有云厂商安全组，请确认已放行"), port, s.loc.T("/tcp）"))
			}
		} else if allowed(port, "tcp") {
			fmt.Fprintf(s.out, "%s %d/tcp\n", s.loc.T("防火墙已放行"), port)
		} else {
			problem(fmt.Sprintf("%s %d/tcp", s.loc.T("防火墙未放行"), port))
		}
	}
	version, err := snell.Version(ctx)
	if err != nil {
		problem(s.loc.T("二进制无法运行:") + " " + err.Error())
	} else {
		fmt.Fprintf(s.out, "%s%s%s\n", s.loc.T("二进制可运行（"), version, s.loc.T("）"))
	}
	installedTag, _ := snell.InstalledTag(ctx)
	if fileTag, fErr := snell.ReadVersionFile(); fErr == nil && version != "" {
		if fileTag != version && !strings.HasPrefix(fileTag, version) {
			problem(fmt.Sprintf("version.txt 记录 (%s) 与二进制输出 (%s) 不一致", fileTag, version))
		}
	}
	if st, stErr := os.Lstat("/etc/snell/adam-snell.env"); stErr == nil && st.Mode().Perm()&0o077 != 0 {
		problem(fmt.Sprintf("/etc/snell/adam-snell.env 权限过宽 (%04o)，应为 0600", st.Mode().Perm()))
	}
	if s.control.Init == "systemd" {
		unit, _ := os.ReadFile("/etc/systemd/system/snell.service")
		if strings.Contains(string(unit), "Restart=always") {
			g.print("服务单元已启用崩溃自动拉起")
		} else {
			problem(s.loc.T("服务单元未启用 Restart=always（旧版单元）"))
		}
	}
	watchdog, _ := maintenance.WatchdogEnabled()
	if !watchdog {
		g.print("保活巡检未开启")
	} else if s.control.Init == "systemd" && s.control.Control(ctx, "is-active", "adam-watchdog.timer") == nil {
		g.print("保活巡检定时器运行中（每 5 分钟）")
	} else {
		problem(s.loc.T("保活巡检定时器未运行"))
	}
	settings, _ := snell.Settings()
	channel := firstValue(settings["SNELL_CHANNEL"], "beta")
	policy := firstValue(settings["SNELL_AUTO_UPDATE_POLICY"], "all")
	if settings["SNELL_LOG_LEVEL"] == "verbose" {
		g.print("提示：当前日志级别为 verbose，排障结束后建议切回 info（adam snell log-level info）")
	}
	if settings["SNELL_AUTO_UPDATE"] != "1" {
		g.print("自动更新未开启")
	} else if s.control.Init == "systemd" && s.control.Control(ctx, "is-active", "adam-maintain.timer") == nil {
		fmt.Fprintf(s.out, "%s%s / %s%s\n", s.loc.T("自动更新已开启（"), channel, policy, s.loc.T("）"))
		if channel == "beta" && policy == "all" {
			g.print("提示：beta 通道开启了无人值守全自动更新，测试版协议变动可能导致客户端断连，可考虑设为 notify-only 或 stable-only")
		}
	} else {
		problem(s.loc.T("自动更新已开启，但每日维护定时器未运行"))
	}
	compareTag := firstValue(installedTag, version)
	if compareTag != "" {
		query, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		current, _ := netdl.ParseVersion(compareTag)
		latest, major, err := snell.ReleaseInfo(query, compareTag, channel)
		if err != nil {
			g.print("暂时连不上官方下载站，无法判断是否有新版本")
		} else if target, err := netdl.ParseVersion(latest); err == nil && target.Compare(current) > 0 {
			fmt.Fprintf(s.out, "%s %s%s %s%s\n", s.loc.T("官方有新版本"), latest, s.loc.T("（当前"), compareTag, s.loc.T("），可用「检查并更新」升级"))
		} else {
			fmt.Fprintln(s.out, s.loc.T("已是"), channel, s.loc.T("通道最新版本"))
		}
		if major != "" {
			s.newMajor(major)
		}
	}
	g.print(menuDivider)
	if problems != 0 {
		return fmt.Errorf("%s %d %s", s.loc.T("发现"), problems, s.loc.T("项问题，可用「一键修复」处理"))
	}
	g.print("健康检查通过")
	return nil
}
