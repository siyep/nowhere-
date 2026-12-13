package xray

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestConvergingRoutes(t *testing.T) {
	for _, route := range []string{"cdn-cdn", "cdn-reality", "reality-cdn", "reality-reality"} {
		t.Run(route, func(t *testing.T) {
			o := NodeOptions{Type: "xhttp-cdn", Route: route, Port: 2053, DownloadListen: 8443, UploadHost: "192.0.2.1", DownloadHost: "2001:db8::2", Domain: "edge.example.org", SNI: "target.example.org", DownloadSNI: "other.example.org", Path: "/shared"}
			if route == "reality-reality" {
				o.Domain = ""
			}
			if err := normalizeNode(&o); err != nil {
				t.Fatal(err)
			}
			n := node{"pair", map[string]string{"N_TYPE": o.Type, "N_PORT": "2053", "N_DOMAIN": o.Domain, "N_SNI": o.SNI, "N_FP": o.Fingerprint}}
			b, err := newNodeFragment(t.Context(), &n, o)
			if err != nil {
				t.Fatal(err)
			}
			var doc object
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			rows := doc["inbounds"].([]any)
			inner := rows[0].(object)
			socket := inner["listen"].(string)
			if len(rows) != 3 || !strings.HasPrefix(socket, "@") || strings.Contains(socket, n.settings["N_UUID"]) || inner["port"] != nil || inner["streamSettings"].(object)["network"] != "xhttp" {
				t.Fatal("invalid internal socket")
			}
			link, err := nodeLink(n, "")
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			var extra object
			if err = json.Unmarshal([]byte(q.Get("extra")), &extra); err != nil {
				t.Fatal(err)
			}
			d := extra["downloadSettings"].(object)
			if u.Hostname() != o.UploadHost || q.Get("mode") != "packet-up" || d["address"] != o.DownloadHost || d["xhttpSettings"].(object)["path"] != q.Get("path") {
				t.Fatal(link)
			}
			for i, leg := range strings.Split(route, "-") {
				front := rows[i+1].(object)
				s := front["streamSettings"].(object)
				sec := "tls"
				if leg == "reality" {
					sec = "reality"
				}
				if s["network"] != "raw" || s["security"] != sec || front["settings"].(object)["fallbacks"].([]any)[0].(object)["dest"] != socket {
					t.Fatal("frontends must use a shared destination")
				}
				if i == 0 && q.Get("security") != sec || i == 1 && (d["security"] != sec || d[sec+"Settings"].(object)["serverName"] != o.DownloadSNI) {
					t.Fatal(link)
				}
				if i == 1 && leg == "reality" && (d["realitySettings"].(object)["shortId"] != n.settings["N_SID"] || d["realitySettings"].(object)["publicKey"] != n.settings["N_PBK"]) {
					t.Fatal("wrong REALITY credentials")
				}
			}
			if len(listeners([]node{n}, nil)) != 2 {
				t.Fatal("missing listener")
			}
			n.settings["N_DOWN_PORT"] = "9443"
			n.settings["N_PATH"] = "/rotated"
			fixed, err := reconcileReality(n, b)
			if err != nil || !strings.Contains(string(fixed), `"port": 9443`) || !strings.Contains(string(fixed), "/rotated") {
				t.Fatal("repair", err)
			}
		})
	}
}
