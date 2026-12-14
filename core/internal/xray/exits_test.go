package xray

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExitRouting(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	for _, proto := range []string{"http", "socks", "vless", "wireguard"} {
		s := ExitServer{Protocol: proto, Address: "1.1.1.1", Port: 8443, SNI: "example.org", UUID: "12345678-abcd-40ef-8123-123456789abc", SecretKey: key, Local: []string{"172.16.0.2/32"}}
		if proto == "wireguard" {
			s.PublicKey = key
		}
		x := Exit{"test", []string{"example.org"}, "closed", s}
		base, _ := renderBase(nil, true, true, true)
		cfg, err := routeExits(base, []Exit{x})
		if err != nil {
			t.Fatal(err)
		}
		text := string(cfg)
		if !strings.Contains(text, "domain:example.org") || strings.Index(text, "geosite:cn") > strings.Index(text, "domain:example.org") || strings.Contains(text, "fallbackTag") || !strings.Contains(text, "53,853") {
			t.Fatal("unsafe routing")
		}
		for _, failure := range []string{"direct", "closed"} {
			x.Failure = failure
			base, _ = renderBase(nil, false, false, false)
			cfg, err = routeExits(base, []Exit{x})
			if err != nil || strings.Contains(string(cfg), "fallbackTag") != (failure == "direct") {
				t.Fatal(failure, err)
			}
			if binary := os.Getenv("ADAM_TEST_XRAY"); binary != "" {
				path := filepath.Join(t.TempDir(), "test.json")
				if err := os.WriteFile(path, cfg, 0600); err != nil {
					t.Fatal(err)
				}
				if out, e := exec.Command(binary, "run", "-test", "-c", path).CombinedOutput(); e != nil {
					t.Errorf("%s: %s", proto, out)
				}
			}
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.2", "host.invalid"} {
		if _, e := (ExitServer{Protocol: "http", Address: ip, Port: 80}).outbound("test"); e == nil {
			t.Fatal("unsafe upstream")
		}
	}
}

func TestExitDefaults(t *testing.T) {
	if _, e := ReadExitServer([]byte("{}")); e == nil {
		t.Fatal("empty profile accepted")
	}
	for _, domain := range []string{"example.org", "all"} {
		base, _ := renderBase(nil, false, false, false)
		cfg, e := routeExits(base, []Exit{{"test", []string{domain}, "closed", ExitServer{Protocol: "http", Address: "1.1.1.1", Port: 443}}})
		var doc struct {
			Routing struct {
				Rules []struct{ OutboundTag string }
			}
		}
		if e != nil || json.Unmarshal(cfg, &doc) != nil {
			t.Fatal("render failed", e)
		}
		rules := doc.Routing.Rules
		want := "direct"
		if domain == "all" {
			want = "exit-test:"
		}
		if rules[len(rules)-1].OutboundTag != want {
			t.Fatal("wrong implicit default")
		}
	}
}
