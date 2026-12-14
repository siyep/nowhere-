package xray

import (
	"context"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Probe through an isolated, loopback-only authenticated proxy with no direct outbound.
func ProbeExit(ctx context.Context, x Exit) string {
	const failed = "unreachable"
	out, e := x.Server.outbound("probe")
	if e != nil {
		return failed
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return failed
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	pass := randomHex(24)
	doc := object{"inbounds": []object{{"protocol": "http", "listen": "127.0.0.1", "port": port, "settings": object{"accounts": []object{{"user": "probe", "pass": pass}}}}}, "outbounds": []object{out}}
	if x.Server.Protocol == "wireguard" {
		doc["dns"] = object{"servers": []string{"1.1.1.1"}, "disableFallback": true}
	}
	raw, e := formatted(doc)
	if e != nil {
		return failed
	}
	cmd := exec.CommandContext(ctx, binary, "run", "-format", "json", "-c", "stdin:")
	cmd.Stdin = strings.NewReader(string(raw))
	if cmd.Start() != nil {
		return failed
	}
	defer func() { cancel(); cmd.Wait() }()
	proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port), User: url.UserPassword("probe", pass)}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer tr.CloseIdleConnections()
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return failed
		case <-time.After(100 * time.Millisecond):
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.ipify.org/", nil)
		resp, e := tr.RoundTrip(req)
		if e != nil {
			if cmd.ProcessState != nil {
				return failed
			}
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 80))
		resp.Body.Close()
		if addr, e := netip.ParseAddr(strings.TrimSpace(string(b))); e == nil && resp.StatusCode == 200 && netdl.IsPublicIP(addr) {
			return addr.String()
		}
		return failed
	}
	return failed
}
