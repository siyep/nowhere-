package xray

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestVisionFallback(t *testing.T) {
	for _, dest := range []string{"", "127.0.0.1:8080", "[::1]:8090", "site.example.com:80"} {
		o := NodeOptions{Type: "vision", Port: 443, SNI: "example.org", Fallback: Fallback{Dest: dest}}
		if err := normalizeNode(&o); err != nil {
			t.Fatal(err)
		}
		n := node{"test", map[string]string{"N_TYPE": "vision", "N_PORT": "443"}}
		data, err := newNodeFragment(t.Context(), &n, o)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(`"fallbacks"`)) != (dest != "") {
			t.Fatal("unexpected fallback presence")
		}
		var doc struct {
			Inbounds []struct {
				Settings struct{ Fallbacks []Fallback }
			}
		}
		if err = json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		rules := doc.Inbounds[0].Settings.Fallbacks
		if dest != "" && (len(rules) != 1 || rules[0] != o.Fallback) {
			t.Fatal(rules)
		}
		if ports := listeners([]node{n}, nil); len(ports) != 1 || ports[0].Port != 443 {
			t.Fatal(ports)
		}
	}
}

func TestRejectFallback(t *testing.T) {
	for _, dest := range []string{"127.0.0.1:443", "localhost:443", "[::1]:443", "0.0.0.0:80", "http://example.com:80", ":80", "@socket", "host:0", "host:65536", "host:abc", "host:80\n", "::1:8080"} {
		if ValidFallback(dest, 443) {
			t.Errorf("accepted %q", dest)
		}
	}
	for _, f := range []Fallback{{"off", 1}, {"", 2}, {"host:80", -1}, {"host:80", 3}} {
		if f.validate("vision", 443) == nil {
			t.Error(f)
		}
	}
	for _, kind := range []string{"xhttp-tls", "xhttp-cdn", "xhttp-reality", "venc", "ss2022"} {
		if (Fallback{Dest: "host:80"}).validate(kind, 443) == nil {
			t.Error(kind)
		}
	}
}
