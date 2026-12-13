package contract

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func verifyCDNRoutes(t *testing.T, f *fixture, lang, lineage string) {
	t.Helper()
	const domain = "portal.example.test"
	for _, split := range []bool{false, true} {
		input := "3\n"
		port, endpoint := "19723", domain+":8443"
		if split {
			port, endpoint = "19722", "192.0.2.9:19722"
			input += "9\n2\n" + domain + "\n" + domain + "\n192.0.2.9\n8443\n" + lineage + "/fullchain.pem\n" + lineage + "/privkey.pem\n"
		} else {
			input += "\n" + domain + "\n1\n8443\n"
		}
		r := f.terminal(input+port+"\n2\nn\nCDN test\n", "/usr/local/bin/adam", "xray", "add")
		f.success(r)
		label := "XHTTP upload and download routes"
		if lang == "zh" {
			label = "XHTTP 上下行分离"
		}
		f.require(strings.Contains(r.stdout, label), "missing split wizard")
		if split {
			warning := "Enter an origin IP or hostname different from the CDN domain"
			if lang == "zh" {
				warning = "请输入与 CDN 域名不同的源站 IP 或域名"
			}
			f.require(strings.Contains(r.stdout, warning), "invalid direct address was not retried")
		}
		link := findLink(r.stdout, "vless://")
		u, err := url.Parse(link)
		f.check(err)
		equal(f, u.Host, endpoint)
		q := u.Query()
		equal(f, q.Get("mode"), "packet-up")
		equal(f, q.Get("sni"), domain)
		var extra map[string]any
		f.check(json.Unmarshal([]byte(q.Get("extra")), &extra))
		down, ok := extra["downloadSettings"].(map[string]any)
		equal(f, ok, split)
		if split {
			equal(f, down["address"], any(domain))
			equal(f, down["port"], any(float64(8443)))
			equal(f, down["security"], any("tls"))
			equal(f, down["network"], any("xhttp"))
			tls := down["tlsSettings"].(map[string]any)
			equal(f, tls["serverName"], any(domain))
			equal(f, tls["alpn"].([]any)[0], any("h2"))
			equal(f, down["xhttpSettings"].(map[string]any)["path"], any(q.Get("path")))
		}
		found := false
		for _, path := range glob("/etc/adam-xray/conf.d/10-in-xhttp-cdn-*.json") {
			var doc struct {
				Inbounds []struct {
					Port           int
					StreamSettings struct {
						XHTTPSettings struct {
							Path  string
							Extra map[string]any
						}
					}
				}
			}
			f.check(json.Unmarshal([]byte(f.read(path)), &doc))
			in := doc.Inbounds[0]
			if in.Port != number(port) {
				continue
			}
			found = true
			x := in.StreamSettings.XHTTPSettings
			equal(f, x.Path, q.Get("path"))
			equal(f, x.Extra["scMaxEachPostBytes"], extra["scMaxEachPostBytes"])
			equal(f, x.Extra["xPaddingBytes"], extra["xPaddingBytes"])
			f.require(x.Extra["scStreamUpServerSecs"] != nil && x.Extra["downloadSettings"] == nil && x.Extra["xmux"] == nil && extra["xmux"] != nil && extra["scMinPostsIntervalMs"] != nil, "wrong XHTTP option placement")
		}
		f.require(found, "missing CDN inbound")
		count := verifyTerminalQR(t, f, r.stdout, []string{link}, "-m", "1")
		t.Logf("%s split=%t server and link verified, endpoint=%s, link bytes=%d, QR decoded and matched=%d", lang, split, endpoint, len(link), count)
	}
}

func verifyPairedRoutes(t *testing.T, f *fixture, lang string) {
	t.Helper()
	for i, route := range []string{"cdn-cdn", "cdn-reality", "reality-cdn", "reality-reality"} {
		up, down := strconv.Itoa(19810+i*2), strconv.Itoa(19811+i*2)
		input := []string{"3", strconv.Itoa(i + 3)}
		if strings.Contains(route, "cdn") {
			input = append(input, "edge.example.test", "1")
		}
		if strings.Contains(route, "reality") {
			input = append(input, "3", "safe.invalid")
		}
		input = append(input, up, "192.0.2.10", "", up, down, "", "2001:db8::20", "", "2", "n")
		if strings.Contains(route, "reality") {
			input = append(input, "")
		}
		input = append(input, route, "")
		r := f.terminal(strings.Join(input, "\n"), "/usr/local/bin/adam", "xray", "add")
		f.success(r)
		hint := "That port is busy or already selected"
		if lang == "zh" {
			hint = "端口占用或重复"
		}
		f.require(strings.Contains(r.stdout, hint) && strings.Contains(r.stdout, "server origin MAIN_IP:"+down), "missing port retry or relay instructions: "+route)
		link := findLink(r.stdout, "vless://")
		u, err := url.Parse(link)
		f.check(err)
		equal(f, u.Hostname(), "192.0.2.10")
		equal(f, strings.Contains(r.stdout, "ML-DSA-65"), strings.Contains(route, "reality"))
		equal(f, strings.Contains(link, "pqv=") || strings.Contains(link, "mldsa65Verify"), false)
		q := u.Query()
		var extra map[string]any
		f.check(json.Unmarshal([]byte(q.Get("extra")), &extra))
		d := extra["downloadSettings"].(map[string]any)
		equal(f, d["address"], any("2001:db8::20"))
		equal(f, d["xhttpSettings"].(map[string]any)["path"], any(q.Get("path")))
		for i, leg := range strings.Split(route, "-") {
			sec := "tls"
			if leg == "reality" {
				sec = leg
			}
			if i == 0 {
				equal(f, q.Get("security"), sec)
			} else {
				equal(f, d["security"], any(sec))
			}
		}
		count := verifyTerminalQR(t, f, r.stdout, []string{link}, "-m", "1")
		t.Logf("%s %s ports %s/%s, link bytes=%d, QR decoded and matched=%d", lang, route, up, down, len(link), count)
	}
}

func verifyRouteLifecycle(f *fixture, run func(...string) result, root string) {
	for _, route := range []string{"cdn-cdn", "cdn-reality", "reality-cdn", "reality-reality"} {
		add := []string{"add", "--type", "xhttp-cdn", "--tag", "pair", "--route", route, "--port", "20321", "--download-listen", "20322", "--upload-host", "192.0.2.8", "--download-host", "2001:db8::12"}
		if strings.Contains(route, "cdn") {
			add = append(add, "--domain", "edge.example.test")
		}
		if strings.Contains(route, "reality") {
			add = append(add, "--sni", "target.example.test")
		}
		f.success(run(add...))
		file := root + "/conf.d/10-in-pair.json"
		old := f.read(file)
		equal(f, strings.Count(old, `"network": "xhttp"`), 1)
		equal(f, strings.Count(old, `"network": "raw"`), 2)
		equal(f, strings.Count(old, "@adam-xhttp-"), 3)
		f.reject(run("edit", "pair", "--download-listen", "20321"), "accepted colliding listeners")
		equal(f, f.read(file), old)
		edit := []string{"edit", "pair", "--port", "20323", "--download-listen", "20324", "--rotate-xhttp"}
		if strings.Contains(route, "reality") {
			edit = append(edit, "--rotate-short-ids", "--sni", "new.example.test")
		}
		f.success(run(edit...))
		updated := f.read(file)
		f.require(strings.Contains(updated, `"port": 20323`) && strings.Contains(updated, `"port": 20324`), "listener edit failed")
		relay := run("relay", "pair")
		f.success(relay)
		f.require(strings.Contains(relay.stdout, "server origin MAIN_IP:20324"), "stale relay")
		f.write(file, strings.ReplaceAll(updated, "@adam-xhttp-", "@broken-"))
		f.success(run("repair"))
		equal(f, f.read(file), updated)
		link := run("links", "pair")
		f.success(link)
		u, err := url.Parse(link.text())
		f.check(err)
		var extra map[string]any
		f.check(json.Unmarshal([]byte(u.Query().Get("extra")), &extra))
		download := extra["downloadSettings"].(map[string]any)
		equal(f, download["xhttpSettings"].(map[string]any)["path"], any(u.Query().Get("path")))
		if strings.HasSuffix(route, "reality") {
			equal(f, download["port"], any(float64(20324)))
			fields := download["realitySettings"].(map[string]any)
			equal(f, fields["serverName"], any("new.example.test"))
			sid := fields["shortId"].(string)
			f.require(!strings.Contains(old, sid) && strings.Contains(updated, sid), "short ID rotation lost")
		}
		if strings.Contains(route, "reality") {
			for _, mode := range []string{"on", "off"} {
				f.success(run("edit", "pair", "--mldsa", mode))
				link := run("links", "pair")
				f.success(link)
				enabled := mode == "on"
				equal(f, strings.Contains(link.stdout, "pqv="), enabled && strings.HasPrefix(route, "reality"))
				equal(f, strings.Contains(link.stdout, "mldsa65Verify"), enabled && strings.HasSuffix(route, "reality"))
				count := 0
				if enabled {
					count = strings.Count(route, "reality")
				}
				equal(f, strings.Count(f.read(file), "mldsa65Seed"), count)
			}
		}
		f.success(run("delete", "pair"))
	}
}
