package realm

import (
	"io"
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
