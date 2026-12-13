package main

import (
	"flag"
	"fmt"
	"strconv"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (x xrayCLI) fallbackFlags(fs *flag.FlagSet, f *xray.Fallback) {
	fs.Func("fallback", x.loc.T("Vision 回落目标 host:port 或 off（默认关闭）"), func(v string) error {
		if v == "" {
			return fmt.Errorf("expected host:port or off")
		}
		f.Dest = v
		return nil
	})
	fs.IntVar(&f.Xver, "fallback-xver", 0, x.loc.T("回落目标的 PROXY protocol 版本（0 关闭，1 或 2）"))
}

func (x xrayCLI) fallbackWizard(port int) (xray.Fallback, error) {
	g := guide{x.out, x.ui, x.loc}
	g.print("仅回落解密后不匹配的 VLESS 首包。REALITY 认证失败仍转到原 target。请使用可信的明文服务，不会为目标开放防火墙。")
	choices := []choice{{"manual", "手动输入 host:port"}}
	sites, err := proxy.Sites()
	if err != nil {
		g.print("无法读取 Caddy 站点，请手动输入目标。")
	}
	for _, site := range sites {
		v := site.Values
		dest := "127.0.0.1:" + firstValue(v["SITE_PORT"], "80")
		if v["SITE_ENABLED"] == "1" && v["SITE_MODE"] == "http" && config.IsValidDomain(v["SITE_DOMAIN"]) && xray.ValidFallback(dest, port) {
			choices = append(choices, choice{dest, "Caddy " + v["SITE_DOMAIN"] + " → " + dest})
		}
	}
	dest := "manual"
	if len(choices) > 1 {
		g.print("仅列出已启用的 Caddy HTTP 站点。请求 Host 必须匹配站点域名。")
		dest, err = g.choose("选择回落目标", "manual", choices...)
		if err != nil {
			return xray.Fallback{}, err
		}
	}
	if dest != "manual" {
		return xray.Fallback{Dest: dest}, nil
	}
	dest, err = g.field("回落目标（如 127.0.0.1:8080）", "", func(s string) bool { return xray.ValidFallback(s, port) }, "请输入有效的 host:port，不能回落到自身监听端口")
	if err != nil {
		return xray.Fallback{}, err
	}
	version, err := g.field("PROXY protocol 版本（0 关闭，仅接收端支持时填 1 或 2）", "0", func(s string) bool { return s == "0" || s == "1" || s == "2" }, "请输入 0、1 或 2")
	xver, _ := strconv.Atoi(version)
	return xray.Fallback{Dest: dest, Xver: xver}, err
}
