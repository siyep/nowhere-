package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

var ErrCloudflare = errors.New("检测到 Cloudflare，请更换非 Cloudflare 伪装域名。Cloudflare detected: choose a non-Cloudflare REALITY destination. --allow-cloudflare may expose a public relay")

// Published Cloudflare proxy prefixes, not all addresses served by its ASN.
var cfPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields("173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

type cfDNS interface {
	LookupCNAME(context.Context, string) (string, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
	LookupTXT(context.Context, string) ([]string, error)
}

func cfName(host string) bool {
	host = "." + strings.TrimSuffix(strings.ToLower(host), ".")
	for _, suffix := range []string{".cloudflare.com", ".cloudflare.net", ".cloudflare-dns.com", ".pages.dev", ".workers.dev", ".cloudflareaccess.com"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}
func cloudflare(ctx context.Context, host string, res cfDNS, head func(context.Context, string) http.Header) bool {
	if cfName(host) {
		return true
	}
	alias, _ := res.LookupCNAME(ctx, host)
	if cfName(alias) {
		return true
	}
	ips, _ := res.LookupNetIP(ctx, "ip", host)
	var public netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		for _, block := range cfPrefixes {
			if block.Contains(ip) {
				return true
			}
		}
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			public = ip
		}
	}
	if !public.IsValid() {
		return false
	}
	h := head(ctx, net.JoinHostPort(public.String(), "443"))
	if h.Get("Cf-Ray") != "" || strings.Contains(strings.ToLower(h.Get("Server")), "cloudflare") {
		return true
	}
	var key strings.Builder
	bytes := public.AsSlice()
	for i := len(bytes) - 1; i >= 0; i-- {
		if public.Is4() {
			fmt.Fprintf(&key, "%d.", bytes[i])
		} else {
			fmt.Fprintf(&key, "%x.%x.", bytes[i]&15, bytes[i]>>4)
		}
	}
	if public.Is4() {
		key.WriteString("origin.asn.cymru.com")
	} else {
		key.WriteString("origin6.asn.cymru.com")
	}
	lines, _ := res.LookupTXT(ctx, key.String())
	for _, line := range lines {
		asn, _, _ := strings.Cut(line, "|")
		for _, num := range strings.Fields(asn) {
			if num == "13335" {
				return true
			}
		}
	}
	return false
}
func Cloudflare(ctx context.Context, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasSuffix(host, ".invalid") {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return cloudflare(ctx, host, net.DefaultResolver, func(ctx context.Context, addr string) http.Header {
		_, h := probeDestination(ctx, addr, host, nil)
		return h
	})
}
