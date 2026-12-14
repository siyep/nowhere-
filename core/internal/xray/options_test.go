package xray

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreOptions(t *testing.T) {
	for _, s := range []string{`{"unknown":1}`, `{"dns":{"servers":["bad"]}}`, `{"mux":999}`, `{"sockopt":{"tcpKeepAliveIdle":-1}}`} {
		if _, e := parseOptions([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
	o, e := parseOptions([]byte(`{"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIP"},"fragment":true,"noise":true,"udp":false,"domainStrategy":"AsIs","loglevel":"error","sockopt":{"tcpKeepAliveIdle":20,"tcpFastOpen":true}}`))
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
	n, e := parseOptions([]byte(`{"sniffing":{"enabled":true},"sockopt":{"tcpKeepAliveIdle":45}}`))
	if e != nil {
		t.Fatal(e)
	}
	b, e = n.node([]byte(`{"inbounds":[{"port":443,"settings":{"id":"kept"}}]}`))
	if e != nil || !strings.Contains(string(b), "kept") || !strings.Contains(string(b), "routeOnly") {
		t.Fatal(string(b))
	}
}
func TestGlobalOptionRouting(t *testing.T) {
	input := []byte(`{"routing":{"rules":[{"domain":["geosite:cn"],"outboundTag":"block"},{"domain":["domain:example.com"],"outboundTag":"exit-home:"},{"network":"tcp,udp","outboundTag":"direct"}]},"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"},{"protocol":"vless","tag":"exit-home:","settings":{"vnext":[{"users":[{"flow":"xtls-rprx-vision"}]}]}}]}`)
	o, _ := parseOptions([]byte(`{"udp":false,"fragment":true}`))
	for range 2 {
		var e error
		input, e = o.base(input, true)
		if e != nil {
			t.Fatal(e)
		}
	}
	text := string(input)
	if strings.Count(text, "adam-direct-udp") != 1 || strings.Index(text, "exit-home:") > strings.Index(text, "adam-direct-udp") || strings.Count(text, `"fragment"`) != 1 {
		t.Fatal(text)
	}
	o.Mux = 2
	if _, e := o.base(input, true); e == nil {
		t.Fatal("vision mux accepted")
	}
	reset, e := (options{}).base(input, true)
	if e != nil || strings.Contains(string(reset), "adam-direct-udp") {
		t.Fatal("stale rule")
	}
}

func TestOptionsOmitDisableRemove(t *testing.T) {
	b := []byte(`{"fragment":true,"mux":8,"noise":true}`)
	for range 2 {
		var e error
		b, e = mergeOptions(b, []byte(`{"fragment":false,"mux":null}`))
		if e != nil || string(b) != `{"fragment":false,"noise":true}` {
			t.Fatal(string(b), e)
		}
	}
	if reset, e := mergeOptions(b, []byte("{}")); e != nil || reset != nil {
		t.Fatal("not reset")
	}
}

func TestProtocolScopedDirectRoutes(t *testing.T) {
	b := []byte(`{"routing":{"rules":[{"outboundTag":"block","domain":["geosite:cn"]},{"outboundTag":"exit-test:","domain":["domain:example.org"]},{"network":"tcp,udp","outboundTag":"direct"}]},"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"},{"tag":"exit-test:","protocol":"vless","streamSettings":{"realitySettings":{}}},{"tag":"vision","protocol":"vless","settings":{"flow":"xtls-rprx-vision-udp443"}}]}`)
	o, _ := parseOptions([]byte(`{"fragment":true,"noise":true,"sockopt":{"tcpFastOpen":true}}`))
	for range 2 {
		var e error
		b, e = o.base(b, true)
		if e != nil {
			t.Fatal(e)
		}
	}
	var d object
	if e := json.Unmarshal(b, &d); e != nil {
		t.Fatal(e)
	}
	rules := d["routing"].(object)["rules"].([]any)
	if len(rules) != 5 || len(d["outbounds"].([]any)) != 6 {
		t.Fatal(string(b))
	}
	for i, tag := range []string{"block", "exit-test:", "adam-fragment", "adam-noise", "direct"} {
		r := rules[i].(object)
		if r["outboundTag"] != tag || i == 2 && r["network"] != "tcp" || i == 3 && r["network"] != "udp" {
			t.Fatal(r)
		}
	}
	for _, v := range d["outbounds"].([]any)[4:] {
		if v.(object)["streamSettings"] != nil {
			t.Fatal("sockopt leaked")
		}
	}
	o.Mux = 2
	if _, e := o.base(b, true); e == nil {
		t.Fatal("mux enabled for incompatible outbounds")
	}
	reset, e := (options{}).base(b, true)
	if e != nil || strings.Contains(string(reset), "adam-") {
		t.Fatal("stale derived route")
	}
}
