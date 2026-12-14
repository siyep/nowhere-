package xray

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreOptions(t *testing.T) {
	for _, s := range []string{`{"unknown":1}`, `{"dns":{"servers":["bad"]}}`, `{"mux":999}`, `{"sniffing":{"enabled":true}}`, `{"sockopt":{"tcpKeepAliveIdle":-1}}`} {
		if _, e := parseOptions([]byte(s), false); e == nil {
			t.Fatal(s)
		}
	}
	o, e := parseOptions([]byte(`{"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIP"},"fragment":true,"noise":true,"udp":false,"domainStrategy":"AsIs","loglevel":"error","sockopt":{"tcpKeepAliveIdle":20,"tcpFastOpen":true}}`), false)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := renderBase(nil, false, false, false)
	if _, e = o.base(b, true); e == nil {
		t.Fatal("DNS collision")
	}
	cfg, e := o.base(b, false)
	if e != nil {
		t.Fatal(e)
	}
	if x := os.Getenv("ADAM_TEST_XRAY"); x != "" {
		p := filepath.Join(t.TempDir(), "opt.json")
		os.WriteFile(p, cfg, 0600)
		if out, e := exec.Command(x, "run", "-test", "-c", p).CombinedOutput(); e != nil {
			t.Fatal(string(out))
		}
	}
	n, e := parseOptions([]byte(`{"sniffing":{"enabled":true},"sockopt":{"tcpKeepAliveIdle":45}}`), true)
	if e != nil {
		t.Fatal(e)
	}
	b, e = n.node([]byte(`{"inbounds":[{"port":443,"settings":{"id":"kept"}}]}`))
	if e != nil || !strings.Contains(string(b), "kept") || !strings.Contains(string(b), "routeOnly") {
		t.Fatal(string(b))
	}
}
