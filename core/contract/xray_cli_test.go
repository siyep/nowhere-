package contract

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractXrayCli(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "none")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("GH_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	proxyPID := f.start(fixture, tmp)
	i := "0"
	for !(fileIs(tmp+"/address", "-s")) {
		f.require(processAlive(proxyPID), "release proxy exited")
		i = strconv.Itoa(number(i) + 1)
		f.require(number(i) < 100, "test \"$i\" -lt 100")
		time.Sleep(100 * time.Millisecond)
	}
	f.setenv("HTTPS_PROXY", "http://"+f.readText(tmp+"/address"))
	f.setenv("SSL_CERT_FILE", tmp+"/ca.pem")
	xr := "/etc/adam-xray"
	runWithEnv := func(env []string, args ...string) result {
		return f.commandWith(env, "", false, append([]string{adam, "--non-interactive", "xray"}, args...)...)
	}
	run := func(args ...string) result { return runWithEnv(nil, args...) }
	f.success(run("install", "--tag", "26.52.2", "--host", "server.example.com", "--auto", "on"))
	f.success(f.grep("", "-Fx", "XRAY_AUTO_UPDATE=\"0\"", xr+"/adam-xray.env"))
	f.checkFile("/opt/adam-xray/xray", "-x", true)
	f.success(f.grep("", "-Fq", "\"100.64.0.0/10\"", xr+"/conf.d/00-base.json"))
	f.reject(f.grep("", "-Fq", "\"::ffff:0:0/96\"", xr+"/conf.d/00-base.json"), "unexpected result for grep -Fq '\"::ffff:0:0/96\"' \"$xr/conf.d/00-base.json\";")
	f.success(run("add", "--tag", "vision", "--type", "vision", "--sni", "one.example.com", "--port", "19443"))
	f.success(run("add", "--tag", "enc", "--type", "venc", "--port", "19444", "--name", "Node & A", "--path", "/special"))
	f.success(run("add", "--tag", "ss", "--type", "ss2022", "--port", "19445", "--method", "2022-blake3-aes-256-gcm"))
	f.success(run("add", "--tag", "cdn", "--type", "xhttp-cdn", "--port", "19446", "--client-port", "8443", "--domain", "cdn.example.com"))
	f.success(run("add", "--tag", "cdnplain", "--type", "xhttp-cdn", "--port", "19447", "--domain", "plain.example.com", "--origin", "plain", "--encryption", "x25519"))
	f.success(run("add", "--tag", "real", "--type", "xhttp-reality", "--port", "19448", "--sni", "two.example.com", "--mldsa", "on"))
	f.success(run("add", "--tag", "tls", "--type", "xhttp-tls", "--port", "19449", "--domain", "cdn.example.com", "--cert", xr+"/certs/cdn/fullchain.pem", "--key", xr+"/certs/cdn/privkey.pem"))
	equal(f, f.mode(xr+"/nodes/vision.env"), "600")
	equal(f, f.mode(xr+"/conf.d/10-in-vision.json"), "640")
	equal(f, f.mode(xr+"/certs/cdn/privkey.pem"), "640")
	f.success(f.grep("", "-Eq", "\"privateKey\": \"[A-Za-z0-9_-]{43}\"", xr+"/conf.d/10-in-vision.json"))
	f.success(f.grep("", "-Fq", "\"maxTimeDiff\": 60000", xr+"/conf.d/10-in-vision.json"))
	checkMLDSA := func(tag string, enabled bool) {
		link := run("links", tag)
		f.success(link)
		equal(f, strings.Contains(f.read(xr+"/conf.d/10-in-"+tag+".json"), `"mldsa65Seed"`), enabled)
		equal(f, strings.Contains(f.read(xr+"/nodes/"+tag+".env"), "N_PQV="), enabled)
		equal(f, strings.Contains(link.stdout, "pqv="), enabled)
		f.require(strings.Contains(link.stdout, "support-x25519mlkem768=true"), "missing REALITY key exchange")
	}
	checkMLDSA("vision", false)
	checkMLDSA("real", true)
	verifyFallback(f, run, adam, xr)
	cf := run("edit", "vision", "--sni", "www.cloudflare.com")
	f.reject(cf, "Cloudflare SNI accepted without override")
	f.require(strings.Contains(cf.stdout+cf.stderr, "Cloudflare"), "missing Cloudflare warning")
	profile := tmp + "/exit.json"
	f.write(profile, `{"protocol":"socks","address":"1.1.1.1","port":1080,"user":"demo","password":"secret-test"}`)
	f.success(run("outbound", "add", "--name", "demo", "--domains", "example.org", "--file", profile))
	equal(f, f.mode(xr+"/exits.json"), "600")
	equal(f, f.mode(xr+"/conf.d/01-exits.json"), "600")
	listing := run("outbound", "list")
	f.success(listing)
	f.require(strings.Contains(listing.stdout, "closed") && !strings.Contains(listing.stdout, "secret-test"), "exit status leaked")
	f.success(run("outbound", "edit", "--name", "demo", "--domains", "all"))
	f.success(run("repair"))
	f.success(run("outbound", "remove", "--name", "demo"))
	f.checkFile(xr+"/conf.d/01-exits.json", "-e", false)
	source := xr + "/conf.d/10-in-vision.json"
	f.success(run("import", "--credentials", source, "--tag", "clone", "--port", "20480"))
	clone := run("links", "clone")
	f.success(clone)
	equal(f, strings.Split(clone.text(), "@")[0], strings.Split(run("links", "vision").text(), "@")[0])
	f.success(run("edit", "clone", "--credentials", "node:vision", "--port", "20481", "--short-ids", "abcd,1234"))
	f.require(strings.Contains(run("links", "clone").stdout, "sid=abcd"), "migration lost shortIds")
	f.success(run("delete", "clone"))
	f.reject(run("edit", "vision", "--mldsa", "invalid"), "accepted invalid ML-DSA mode")
	f.reject(run("edit", "ss", "--mldsa", "on"), "accepted ML-DSA without REALITY")
	f.success(run("edit", "vision", "--mldsa", "on"))
	checkMLDSA("vision", true)
	f.success(run("edit", "vision", "--mldsa", "off"))
	checkMLDSA("vision", false)
	equal(f, output(strconv.Itoa(strings.Count(f.grep(run("list", "--json").stdout, "-o", "\"tag\":").stdout, "\n"))).text(), "7")
	f.success(f.grep(run("links", "vision").stdout, "-Eq", "^vless://.*@server.example.com:19443.*security=reality.*sid="))
	f.success(f.grep(run("links", "enc").stdout, "-Fq", "encryption=mlkem768x25519plus.native.0rtt.public"))
	f.success(f.grep(run("links", "enc").stdout, "-Fq", "#Node%20&%20A"))
	f.success(f.grep(run("links", "ss").stdout, "-Eq", "^ss://[^@]+@server.example.com:19445#ss"))
	f.success(f.grep(run("links", "cdn").stdout, "-Fq", "@cdn.example.com:8443?"))
	f.success(f.grep(run("links", "tls").stdout, "-Fq", "@server.example.com:19449?"))
	f.success(f.grep("", "-Fq", "\"security\": \"none\"", xr+"/conf.d/10-in-cdnplain.json"))
	f.success(f.grep("", "-Fq", "native.600s.xsecret", xr+"/conf.d/10-in-cdnplain.json"))
	f.copy(xr+"/conf.d/10-in-vision.json", tmp+"/vision-before.json")
	f.copy(xr+"/nodes/vision.env", tmp+"/vision-before.env")
	f.reject(runWithEnv([]string{"FAIL_XRAY_VALIDATE=1"}, "edit", "vision", "--sni", "fail.example.com"), "unexpected result for FAIL_XRAY_VALIDATE=1 run edit vision --sni fail.example.com;")
	equal(f, f.hash(tmp+"/vision-before.json"), f.hash(xr+"/conf.d/10-in-vision.json"))
	equal(f, f.hash(tmp+"/vision-before.env"), f.hash(xr+"/nodes/vision.env"))
	f.success(run("edit", "vision", "--sni", "renamed.example.com", "--port", "19450", "--rotate-short-ids", "--rotate-pq"))
	f.success(run("edit", "real", "--rotate-xhttp", "--fp", "firefox"))
	checkMLDSA("real", true)
	checkMLDSA("vision", true)
	f.success(f.terminal("6\n2\n", adam, "xray", "edit", "real"))
	checkMLDSA("real", false)
	f.success(f.terminal("6\n1\n", adam, "xray", "edit", "real"))
	checkMLDSA("real", true)
	f.success(f.grep(run("links", "vision").stdout, "-Fq", "sni=renamed.example.com"))
	f.success(f.grep(run("links", "real").stdout, "-Fq", "fp=firefox"))
	f.require(f.hash(tmp+"/vision-before.env") != f.hash(xr+"/nodes/vision.env"), "test \"$(file_hash \"$tmp/vision-before.env\")\" != \"$(file_hash \"$xr/nodes/vision.env\")\"")
	f.reject(run("add", "--type", "vision", "--tag", "taken", "--port", "19450", "--sni", "example.com"), "unexpected result for run add --type vision --tag taken --port 19450 --sni example.com;")
	f.checkFile(xr+"/nodes/taken.env", "-e", false)
	f.reject(run("add", "--type", "vision", "--tag", "../escape", "--port", "19457", "--sni", "example.com"), "unexpected result for run add --type vision --tag ../escape --port 19457 --sni example.com;")
	f.success(run("set-host", "2001:db8::1"))
	f.success(f.grep(run("links", "vision").stdout, "-Fq", "@[2001:db8::1]:19450?"))
	f.success(run("cnblock", "off"))
	equal(f, run("cnblock").text(), "false")
	f.success(run("health"))
	f.success(run("add", "--type", "xhttp-tls", "--tag", "split", "--domain", "cdn.example.com", "--port", "19457",
		"--cert", xr+"/certs/cdn/fullchain.pem", "--key", xr+"/certs/cdn/privkey.pem",
		"--upload-host", "192.0.2.4", "--client-port", "8443", "--xhttp-tuning", `{"scMaxEachPostBytes":262144}`))
	f.success(run("edit", "split", "--path", "/new-path", "--padding", "100-900", "--port", "19458"))
	split := run("links", "split")
	f.success(split)
	for _, part := range []string{"@192.0.2.4:19458?", "downloadSettings", "262144", "8443", "new-path"} {
		f.require(strings.Contains(split.stdout, part), "edited TLS split link is missing "+part)
	}
	f.success(f.grep("", "-Fq", `"scMaxEachPostBytes": 262144`, xr+"/conf.d/10-in-split.json"))
	f.success(run("delete", "split"))
	verifyRouteLifecycle(f, run, xr)
	f.success(run("delete", "tls"))
	f.checkFile(xr+"/certs/tls/privkey.pem", "-e", false)
	f.success(run("del", "vision"))
	f.checkFile(xr+"/nodes/vision.env", "-e", false)
	f.checkFile(xr+"/conf.d/10-in-vision.json", "-e", false)
	f.reject(f.command(adam, "--yes", "--non-interactive", "xray", "uninstall"), "unexpected result for \"$ADAM\" --yes --non-interactive xray uninstall;")
	f.checkFile("/opt/adam-xray/xray", "-x", true)
	f.success(f.terminal("yes\nn\n", adam, "xray", "uninstall"))
	f.checkFile("/opt/adam-xray/xray", "-e", false)
	f.checkFile(xr+"/nodes/real.env", "-f", true)
	f.success(run("install", "--tag", "26.52.2", "--host", "server.example.com"))
	f.success(f.grep(run("links", "real").stdout, "-Fq", "@server.example.com:19448?"))
	f.reject(f.command(adam, "--yes", "--non-interactive", "xray", "uninstall", "--purge"), "unexpected result for \"$ADAM\" --yes --non-interactive xray uninstall --purge;")
	f.checkFile("/opt/adam-xray/xray", "-x", true)
	f.success(f.terminal("yes\n", adam, "xray", "uninstall", "--purge"))
	f.checkFile(xr, "-e", false)
}

func verifyFallback(f *fixture, run func(...string) result, adam, root string) {
	file := root + "/conf.d/10-in-vision.json"
	before := run("links", "vision")
	f.success(before)
	env := f.hash(root + "/nodes/vision.env")
	check := func(dest string, xver int) {
		data := f.read(file)
		equal(f, strings.Contains(data, `"fallbacks"`), dest != "")
		if dest != "" {
			f.require(strings.Contains(data, `"dest": "`+dest+`"`), "wrong fallback destination")
			f.require(strings.Contains(data, `"xver": `+strconv.Itoa(xver)), "wrong PROXY version")
		}
		link := run("links", "vision")
		f.success(link)
		equal(f, link.stdout, before.stdout)
		equal(f, f.hash(root+"/nodes/vision.env"), env)
	}
	check("", 0)
	f.reject(run("edit", "real", "--fallback", "127.0.0.1:8080"), "accepted XHTTP fallback")
	f.reject(run("edit", "vision", "--fallback-xver", "2"), "missing fallback target")
	f.success(run("edit", "vision", "--fallback", "127.0.0.1:8080", "--fallback-xver", "2"))
	f.success(run("health"))
	f.success(run("repair"))
	check("127.0.0.1:8080", 2)
	f.success(run("edit", "vision", "--fallback", "[::1]:8081", "--fallback-xver", "1"))
	check("[::1]:8081", 1)
	f.reject(run("edit", "vision", "--port", "8081"), "changed listener to its fallback port")
	f.success(run("edit", "vision", "--fallback", "off"))
	check("", 0)
	f.success(f.terminal("7\n1\nbad\n127.0.0.1:8082\n3\n2\n", adam, "xray", "edit", "vision"))
	check("127.0.0.1:8082", 2)
	for _, lang := range []string{"zh", "en"} {
		f.setenv("ADAM_LANG", lang)
		added := f.terminal("1\n3\nsafe.invalid\n19561\n2\nn\ny\n127.0.0.1:8085\n0\nweb\n", adam, "xray", "add")
		f.success(added)
		prompt := "Enable VLESS fallback?"
		if lang == "zh" {
			prompt = "启用 VLESS 回落？"
		}
		f.require(strings.Contains(added.stdout, prompt), "missing localized Vision fallback prompt")
		files := glob(root + "/conf.d/10-in-vision-*.json")
		equal(f, len(files), 1)
		f.require(strings.Contains(f.read(files[0]), `"dest": "127.0.0.1:8085"`), "missing wizard fallback")
		tag := strings.TrimSuffix(strings.TrimPrefix(files[0], root+"/conf.d/10-in-"), ".json")
		f.success(run("delete", tag))
	}
	f.mkdirAll("/etc/adam-caddy/sites")
	f.write("/etc/adam-caddy/sites/demo.env", `SITE_ENABLED="1"
SITE_MODE="http"
SITE_DOMAIN="site.example.org"
SITE_PORT="8083"
`)
	f.success(f.terminal("7\n1\n2\n", adam, "xray", "edit", "vision"))
	check("127.0.0.1:8083", 0)
	f.success(f.terminal("7\n2\n", adam, "xray", "edit", "vision"))
	check("", 0)
	f.success(run("add", "--type", "vision", "--tag", "fb", "--port", "19560", "--sni", "target.example.org", "--fallback", "localhost:8084"))
	f.require(strings.Contains(f.read(root+"/conf.d/10-in-fb.json"), `"dest": "localhost:8084"`), "missing fallback on add")
	f.success(run("delete", "fb"))
}
