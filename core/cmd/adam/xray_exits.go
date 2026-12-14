package main

import (
	"context"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/xray"
	"io"
	"os"
	"strings"
)

func (x xrayCLI) exits(ctx context.Context, args []string) error {
	g := guide{x.out, x.ui, x.loc}
	interactive := len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive
	action := ""
	if interactive {
		var e error
		action, e = g.choose("出站路由（默认失败断开，直连回退会暴露本机 IP）", "list", choice{"list", "列出出站"}, choice{"add", "添加出站"}, choice{"edit", "修改出站"}, choice{"remove", "删除出站"}, choice{"doctor", "检查出口 IP 与连通性"}, choice{"0", "取消"})
		if e != nil || action == "0" {
			return e
		}
	} else if len(args) > 0 {
		action, args = args[0], args[1:]
	}
	if action == "list" || action == "doctor" {
		xs, e := xray.Exits()
		if e != nil {
			return e
		}
		for _, v := range xs {
			fmt.Fprintf(x.out, "%s\t%s\t%s\t%s\n", v.Name, v.Server.Protocol, strings.Join(v.Domains, ","), v.Failure)
			if action == "doctor" {
				fmt.Fprintln(x.out, xray.ProbeExit(ctx, v))
			}
		}
		return nil
	}
	if action != "add" && action != "edit" && action != "remove" {
		return fmt.Errorf("usage: adam xray outbound add|edit|remove|list|doctor")
	}
	fs := x.flags("outbound")
	var next xray.Exit
	fs.StringVar(&next.Name, "name", "", "route name")
	file := fs.String("file", "", "upstream JSON file or -")
	domains := fs.String("domains", "", "comma-separated domains, geosite:NAME or all")
	fs.StringVar(&next.Failure, "failure", "", "closed or direct")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if interactive {
		var err error
		next.Name, err = g.field("出站名称", "", nonempty, "请输入名称")
		if err != nil {
			return err
		}
		if action == "remove" {
			ok, e := g.confirm("删除规则后流量可能改为直连，确认继续？", false)
			if !ok || e != nil {
				return e
			}
		} else {
			*file, err = g.field("上游 JSON 文件路径（SOCKS / HTTP / WireGuard / VLESS）", "", nonempty, "请输入文件路径")
			if err != nil {
				return err
			}
			*domains, err = g.field("分流域名（逗号分隔）、geosite:场景 或 all", "", nonempty, "请输入域名")
			if err != nil {
				return err
			}
			next.Failure, err = g.choose("上游故障策略", "closed", choice{"closed", "断开连接（默认）"}, choice{"direct", "直连（暴露本机出口 IP）"})
			if err != nil {
				return err
			}
		}
	}
	if *domains != "" {
		next.Domains = strings.Split(*domains, ",")
	}
	if *file != "" {
		f := os.Stdin
		if *file != "-" {
			var err error
			f, err = os.Open(*file)
			if err != nil {
				return err
			}
			defer f.Close()
		}
		b, e := io.ReadAll(io.LimitReader(f, 65537))
		if e != nil || len(b) > 65536 {
			return fmt.Errorf("invalid profile")
		}
		next.Server, e = xray.ReadExitServer(b)
		if e != nil {
			return e
		}
	}
	if next.Failure == "direct" {
		fmt.Fprintln(x.control.Runner.Err, x.loc.T("直连（暴露本机出口 IP）"))
	}
	return xray.ChangeExit(ctx, x.control, action, next)
}
