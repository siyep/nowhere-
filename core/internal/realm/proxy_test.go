package realm

import (
	"strings"
	"testing"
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
