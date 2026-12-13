package xray

import (
	"encoding/json"
	"net/url"
	"testing"

	"github.com/siyep/nowhere-/core/internal/config"
)

func TestSplitTransport(t *testing.T) {
	for _, kind := range []string{"xhttp-cdn", "xhttp-tls"} {
		o := NodeOptions{Type: kind, Port: 2053, ClientPort: 8443, Domain: "edge.example.org", UploadHost: "[2001:db8::2]", Certificate: "cert", Key: "key", Path: "/test", Padding: "100-300", Tuning: `{"scMaxEachPostBytes":524288,"xmux":{"maxConnections":0,"maxConcurrency":12}}`}
		if err := normalizeNode(&o); err != nil {
			t.Fatal(err)
		}
		n := node{"test", map[string]string{"N_TYPE": kind, "N_DOMAIN": o.Domain, "N_PORT": "2053", "N_FP": "chrome"}}
		data, err := newNodeFragment(t.Context(), &n, o)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Inbounds []struct {
				StreamSettings struct {
					XHTTPSettings struct{ Extra map[string]any }
				}
			}
		}
		if err = json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		server := doc.Inbounds[0].StreamSettings.XHTTPSettings.Extra
		if server["scMaxEachPostBytes"] != float64(524288) || server["scStreamUpServerSecs"] == nil || len(server) != 3 {
			t.Fatal(server)
		}
		env, err := config.RenderSafeEnv(n.settings)
		if err != nil {
			t.Fatal(err)
		}
		n.settings, err = config.ParseEnvBytes(env, nil)
		if err != nil {
			t.Fatal(err)
		}
		n.settings["N_PATH"] = "/rotated"
		link, err := nodeLink(n, "ignored.test")
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		var client map[string]any
		if err = json.Unmarshal([]byte(q.Get("extra")), &client); err != nil {
			t.Fatal(err)
		}
		down := client["downloadSettings"].(map[string]any)
		if u.Host != "[2001:db8::2]:2053" || q.Get("mode") != "packet-up" || q.Get("sni") != o.Domain || down["address"] != o.Domain || down["port"] != float64(8443) || down["xhttpSettings"].(map[string]any)["path"] != q.Get("path") || client["scMaxEachPostBytes"] != server["scMaxEachPostBytes"] || client["scStreamUpServerSecs"] != nil || client["xmux"].(map[string]any)["maxConcurrency"] != float64(12) {
			t.Fatal(link)
		}
	}
}

func TestSplitValidation(t *testing.T) {
	for _, raw := range []string{`{"scMaxEachPostBytes":0}`, `{"xmux":{"maxConcurrency":2}}`, `{"xmux":{"hKeepAlivePeriod":-1}}`, `{"scStreamUpServerSecs":0}`, `{"scMinPostsIntervalMs":-1}`, `{"typo":2}`, `{}{}`} {
		o := NodeOptions{Type: "xhttp-cdn", Domain: "cdn.example.org", Port: 443, Tuning: raw}
		if normalizeNode(&o) == nil {
			t.Fatal(raw)
		}
	}
	for _, host := range []string{"cdn.example.org", "https://origin.test", "origin.test:443", "bad host", "origin.test"} {
		o := NodeOptions{Type: "xhttp-cdn", Domain: "cdn.example.org", Port: 443, UploadHost: host}
		if host != "origin.test" {
			o.Certificate, o.Key = "cert", "key"
		}
		if normalizeNode(&o) == nil {
			t.Fatal(host)
		}
	}
}

func TestLegacyCDNLink(t *testing.T) {
	n := node{"old", map[string]string{
		"N_TYPE": "xhttp-cdn", "N_DOMAIN": "cdn.example.org", "N_CPORT": "8443",
		"N_PORT": "2053", "N_PATH": "/old", "N_XPAD": "150-900", "N_ORIGIN": "plain",
	}}
	link, err := nodeLink(n, "origin.example.org")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "cdn.example.org:8443" || u.Query().Get("extra") != `{"xPaddingBytes":"150-900"}` || u.Query().Get("mode") != "packet-up" {
		t.Fatal(link)
	}
}
