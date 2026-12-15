package realm

import (
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/siyep/nowhere-/core/internal/config"
)

func TestRelayOptions(t *testing.T) {
	v := map[string]string{"RULE_LIP": "127.0.0.1", "RULE_LPORT": "1234", "RULE_RHOST": "server.test", "RULE_RPORT": "5432", "RULE_SEND_PROXY": "1", "RULE_THROUGH": "127.0.0.2"}
	for _, ver := range []string{"", "1", "2", "3"} {
		v["RULE_SEND_PROXY_VERSION"] = ver
		r, e := renderRule("a", v)
		if ver == "3" {
			if e == nil {
				t.Fatal("accepted v3")
			}
			continue
		}
		if ver == "" {
			ver = "2"
		}
		if e != nil || !strings.Contains(r.fragment, "send_proxy_version = "+ver) || !strings.Contains(r.fragment, "127.0.0.2") {
			t.Fatal(e, r.fragment)
		}
	}
}

func TestNetworkDefaults(t *testing.T) {
	if !strings.Contains(baseConfig, "udp_timeout = 60") || !strings.Contains(baseConfig, "zero_copy = true") {
		t.Fatal(baseConfig)
	}
	for _, s := range []string{"udp_timeout = 30", "udp_timeout=125 # custom"} {
		base := "[network]\n" + s + "\n"
		got := networkDefaults(base)
		if !strings.Contains(got, s) || strings.Count(got, "udp_timeout") != 1 || !strings.Contains(got, "zero_copy = true") || networkDefaults(got) != got {
			t.Fatal(got)
		}
	}
}
func TestDualStack(t *testing.T) {
	dir := t.TempDir()
	for _, ip := range []string{"::", "0.0.0.0"} {
		v := map[string]string{"RULE_ENABLED": "1", "RULE_LIP": ip, "RULE_LPORT": "8080", "RULE_RHOST": "example.org", "RULE_RPORT": "80"}
		id := "v4"
		if ip == "::" {
			id = "v6"
		}
		if e := config.WriteSafeEnvAtomic(filepath.Join(dir, id+".env"), v, 0700, 0600); e != nil {
			t.Fatal(e)
		}
		rules, e := loadRules(dir, io.Discard)
		if e != nil || len(rules) != map[string]int{"v6": 1, "v4": 2}[id] {
			t.Fatal(e, rules)
		}
		for _, r := range rules {
			if strings.Contains(r.fragment, "ipv6_only = true") != (len(rules) == 2 && r.name == "v6") {
				t.Fatal(r.fragment)
			}
		}
	}
}

func TestSnellTargets(t *testing.T) {
	targets := snellTargets{[]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:8000"), netip.MustParseAddrPort("[::1]:8001"), netip.MustParseAddrPort("[::]:8002")}, map[netip.Addr]bool{netip.MustParseAddr("192.0.2.6"): true}}
	for _, tc := range []struct {
		host string
		p    int
		want bool
	}{
		{"localhost", 8000, true}, {"127.0.0.1", 8000, true}, {"::ffff:127.0.0.1", 8000, true}, {"[::1]", 8001, true}, {"192.0.2.6", 8000, true},
		{"127.0.0.1", 8002, true}, {"192.0.2.6", 8002, true}, {"[::1]", 8002, true}, {"localhost", 8002, true},
		{"192.0.2.7", 8002, false}, {"unknown.example", 8002, false},
		{"192.0.2.7", 8000, false}, {"unknown.example", 8000, false}, {"127.0.0.1", 8001, false}, {"::1", 8000, false}, {"127.0.0.1", 8443, false},
	} {
		if targets.endpoint(tc.host, tc.p) != tc.want {
			t.Fatal(tc)
		}
	}
	if !targets.matches(map[string]string{"RULE_EXTRA_REMOTES": "remote.example:443, [::1]:8001"}) {
		t.Fatal("missed backup target")
	}
}
