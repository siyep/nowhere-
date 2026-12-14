package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/xhttp"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (x xrayCLI) pairedWizard(ctx context.Context, n *xray.NodeOptions) error {
	g := guide{x.out, x.ui, x.loc}
	g.print("两条线路必须回到本机同一 XHTTP 节点，保留相同路径。请放行两个本机 TCP 端口。")
	var err error
	n.Type = "xhttp-reality"
	if strings.Contains(n.Route, "cdn") {
		n.Type, n.Origin = "xhttp-cdn", "tls"
		g.print("CDN 入口需要客户端信任的 HTTPS 域名证书。回源使用 TLS，保留路径，关闭缓存和缓冲。")
		n.Domain, err = g.field("已接入 CDN 的域名（如 cdn.example.com）", "", config.IsValidDomain, "域名格式不正确")
		if err != nil {
			return err
		}
		cert, err := g.choose("CDN 回源方式：", "tls", choice{"tls", "TLS 回源 + 自签证书（Cloudflare SSL/TLS 模式选 Full）"}, choice{"manual", "TLS 回源 + 已有证书（Cloudflare Full (strict) 可用，续期后自动同步）"})
		if err != nil {
			return err
		}
		if cert == "manual" {
			n.Certificate, err = g.field("证书文件路径（fullchain.pem）", "", nonempty, "请输入证书文件路径")
			if err != nil {
				return err
			}
			n.Key, err = g.field("私钥文件路径（privkey.pem）", "", nonempty, "请输入私钥文件路径")
			if err != nil {
				return err
			}
		}
	}
	if strings.Contains(n.Route, "reality") {
		g.print("REALITY 无需本地证书。请填写源站或转发机的公网地址，分享链接会包含该地址。")
		n.SNI, err = x.realitySNI(ctx)
		if err != nil {
			return err
		}
	}
	for i, leg := range strings.Split(n.Route, "-") {
		label, listen, addr, public := "上传入口的本机监听端口", &n.Port, &n.UploadHost, &n.ClientPort
		addressLabel := "上传入口的公网 IP 或域名"
		if i == 1 {
			label, listen, addr, public = "下载入口的本机监听端口", &n.DownloadListen, &n.DownloadHost, &n.DownloadPort
			addressLabel = "下载入口的公网 IP 或域名（可用另一台转发机）"
		}
		for {
			port, err := g.port(label, []string{"2053", "8443"}[i])
			if err != nil {
				return err
			}
			*listen, _ = strconv.Atoi(port)
			if (i == 0 || *listen != n.Port) && xray.CheckNodePort(ctx, n.Type, *listen) == nil {
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			g.print("端口占用或重复，请改用另一个监听端口。")
		}
		sni := n.Domain
		if leg == "reality" {
			sni = n.SNI
		}
		if i == 1 {
			name, err := g.field("下载 SNI（CDN 域名或 REALITY 伪装站点）", sni, config.IsValidDomain, "域名格式不正确")
			if err != nil {
				return err
			}
			if leg == "reality" && name != sni && xray.Cloudflare(ctx, name) {
				name, err = x.retrySNI(ctx)
				if err != nil {
					return err
				}
			}
			if name != sni {
				n.DownloadSNI = name
				sni = name
			}
		}
		host, port := sni, 443
		if leg == "reality" {
			host, port = "", *listen
		}
		if i == 0 && n.Route == "cdn-cdn" {
			g.print("两个 CDN 入口需使用不同域名或端口，分别回源至对应的本机端口。")
		}
		for {
			*addr, err = g.field(addressLabel, host, config.IsSafeHost, "请输入有效的 IP 或域名")
			if err != nil {
				return err
			}
			raw, err := g.port("客户端连接该入口的公网端口", strconv.Itoa(port))
			if err != nil {
				return err
			}
			*public, _ = strconv.Atoi(raw)
			upPort := n.ClientPort
			if upPort == 0 {
				upPort = n.Port
			}
			if i == 1 && strings.EqualFold(strings.Trim(*addr, "[]"), strings.Trim(n.UploadHost, "[]")) && *public == upPort {
				g.print("两个公网入口不能使用相同的地址和端口，请重新填写下载入口。")
				continue
			}
			if leg == "reality" && *public == *listen {
				*public = 0
			}
			break
		}
	}
	return nil
}

func (x xrayCLI) routeSummary(v map[string]string) {
	up, down, err := xhttp.Endpoints(v)
	if err != nil {
		fmt.Fprintln(x.out, err)
		return
	}
	for i, e := range []xhttp.Endpoint{up, down} {
		fmt.Fprintln(x.out, x.loc.T([]string{"上传入口", "下载入口"}[i]), strings.Split(v["N_ROUTE"], "-")[i], net.JoinHostPort(e.Address, strconv.Itoa(e.Port)), "SNI", e.SNI, "→", x.loc.T("本机端口"), []string{v["N_PORT"], v["N_DOWN_PORT"]}[i])
	}
}

func (x xrayCLI) relayGuide(v map[string]string) error {
	_, down, err := xhttp.Endpoints(v)
	if err != nil {
		return err
	}
	g := guide{x.out, x.ui, x.loc}
	g.print("如下载经过另一台 VPS，在该机配置 HAProxy TCP 透传。将 MAIN_IP 换成主机地址，放行转发端口，不要创建第二个 XHTTP 节点。")
	port := down.Port
	if !down.Reality {
		g.print("将下载 CDN 的回源地址指向转发机，端口使用下方 bind 值，回源 SNI 使用主机证书域名。")
		port, _ = strconv.Atoi(v["N_DOWN_PORT"])
	}
	fmt.Fprintf(x.out, "listen adam-down-%s\n  bind *:%d\n  mode tcp\n  timeout connect 5s\n  timeout client 1h\n  timeout server 1h\n  server origin MAIN_IP:%s\n", v["N_TAG"], port, v["N_DOWN_PORT"])
	return nil
}
