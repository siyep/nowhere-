package xray

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
)

type testDNS struct{ alias, ip, asn string }

func (d testDNS) LookupCNAME(context.Context, string) (string, error) { return d.alias, nil }
func (d testDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(d.ip)}, nil
}
func (d testDNS) LookupTXT(context.Context, string) ([]string, error) { return []string{d.asn}, nil }
func TestCFSignals(t *testing.T) {
	for _, c := range []struct {
		d    testDNS
		h    http.Header
		want bool
	}{
		{testDNS{"edge.cloudflare.net.", "192.0.2.1", ""}, nil, true},
		{testDNS{"", "2606:4700::1", ""}, nil, true},
		{testDNS{"", "192.0.2.1", "13335 | test"}, nil, true},
		{testDNS{"", "192.0.2.1", ""}, http.Header{"Cf-Ray": {"abc"}}, true},
		{testDNS{"", "192.0.2.1", ""}, http.Header{"Server": {"Cloudflare"}}, true},
		{testDNS{"notcloudflare.net", "192.0.2.1", ""}, nil, false},
	} {
		if cloudflare(t.Context(), "demo.test", c.d, func(context.Context, string) http.Header { return c.h }) != c.want {
			t.Error(c)
		}
	}
}
