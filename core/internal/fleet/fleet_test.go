package fleet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func sample() Nodes {
	return Nodes{{"edge", "edge.example", "root", "/root/.ssh/id", "", 60000}, {"exit", "exit.example", "root", "/root/.ssh/id", "edge", 60000}}
}
func TestInventoryAndCanary(t *testing.T) {
	ns := sample()
	p := t.TempDir() + "/inventory"
	if e := ns.Save(p); e != nil {
		t.Fatal(e)
	}
	if got, e := Load(p); e != nil || len(got) != 2 {
		t.Fatal(got, e)
	}
	os.Chmod(p, 0644)
	if _, e := Load(p); e == nil {
		t.Fatal("read insecure file")
	}
	var out bytes.Buffer
	calls := 0
	r := func(n Node, b []byte, args ...string) ([]byte, error) {
		calls++
		if n.Name != "edge" {
			t.Fatal("passed failed canary")
		}
		if args[0] == "status" {
			return []byte(`{"services":{"snell":{"installed":true,"state":"active"}}}`), nil
		}
		if args[0] == "doctor" {
			return nil, errors.New("offline")
		}
		return []byte("secret"), nil
	}
	if ns.Run(&out, r, "upgrade", true) == nil || calls != 3 || strings.Contains(out.String(), "secret") {
		t.Fatal(out.String(), calls)
	}
	ns[0].Via = "exit"
	if ns.Validate() == nil {
		t.Fatal("cycle")
	}
}
func TestRedactAndExport(t *testing.T) {
	ns := sample()
	r := func(n Node, b []byte, a ...string) ([]byte, error) {
		if a[0] == "status" {
			return []byte(`{"schema_version":1,"services":{"xray":{"installed":true,"state":"secret"}},"password":"secret","memory":{"oom":"drift","zram":"secret","secret":"low"}}`), nil
		}
		switch a[2] {
		case "surge":
			return []byte("A = snell, x.org, 80, psk=secret, version=6\nB = snell, x.org, 81, psk=other, version=5\n"), nil
		case "mihomo":
			return []byte("- name: A\n  type: vless\n"), nil
		default:
			return []byte(`[{"type":"vless","tag":"A"}]`), nil
		}
	}
	var out bytes.Buffer
	if e := ns.Run(&out, r, "status", false); e != nil || !strings.Contains(out.String(), "memory.oom=drift") || strings.Contains(out.String(), "secret") {
		t.Fatal(e, out.String())
	}
	dir := t.TempDir() + "/new"
	if e := ns.Export(dir, r); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]string{"egern.yaml": "prev_hop: edge-1", "surge.conf": "underlying-proxy=edge-1", "mihomo.yaml": "dialer-proxy: edge-1", "sing-box.json": `"detour": "edge-1"`} {
		p := dir + "/" + k
		b, e := os.ReadFile(p)
		if e != nil || !strings.Contains(string(b), v) {
			t.Fatal(k, e)
		}
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0600 {
			t.Fatal("permissions")
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestEncryptedRotation(t *testing.T) {
	var body []byte
	deleted := false
	s := Store{Account: strings.Repeat("f", 32), Bucket: "test", Prefix: "archive", Keep: 1, Access: "id", Secret: "secret", Passphrase: "private encrypted fixture"}
	s.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.Header.Get("Authorization"), "/auto/s3/aws4_request") || r.URL.Scheme != "https" {
			t.Fatal("signature")
		}
		var result []byte
		switch r.Method {
		case "PUT":
			body, _ = io.ReadAll(r.Body)
		case "GET":
			if r.URL.Query().Get("prefix") == "archive/edge/" {
				result = []byte(fmt.Sprint("<ListBucketResult><Contents><Key>archive/edge/20000101T000000Z-0000000000000000.tgz.gcm</Key></Contents><Contents><Key>archive/edge/users.txt</Key></Contents></ListBucketResult>"))
			} else {
				result = body
			}
		case "DELETE":
			if !strings.Contains(r.URL.Path, "20000101") {
				t.Fatal("unrelated object")
			}
			deleted = true
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(result))}, nil
	})
	key, e := s.Upload("edge", strings.NewReader("confidential"))
	if e != nil || !deleted || bytes.Contains(body, []byte("confidential")) {
		t.Fatal(e)
	}
	var b bytes.Buffer
	e = s.Download(key, &b)
	if e != nil || b.String() != "confidential" {
		t.Fatal(e)
	}
	if body[0] != version {
		t.Fatal("version")
	}
	if s.Download(strings.Replace(key, "edge/", "exit/", 1), io.Discard) == nil {
		t.Fatal("unbound node")
	}
	body[31] ^= 1
	if e = s.Download(key, io.Discard); e == nil {
		t.Fatal("accepted tampered object")
	}
}
func TestBaselineEveryNodeAndSSH(t *testing.T) {
	ns := sample()
	calls := 0
	e := ns.Run(io.Discard, func(n Node, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "status" {
			calls++
		}
		state := "active"
		if args[0] == "doctor" && n.Name == "exit" {
			state = "inactive"
		}
		return []byte(fmt.Sprintf(`{"schema_version":1,"services":{"xray":{"installed":true,"state":%q}}}`, state)), nil
	}, "upgrade", true)
	if e == nil || calls != 2 {
		t.Fatal(calls, e)
	}
	var log tailLog
	log.Write([]byte(strings.Repeat("x", 5000) + "permission denied: secret-token"))
	if len(log) > 4096 || log.reason() != "permission denied" {
		t.Fatal("unsafe stderr")
	}
	ns[0].User = "-o"
	if ns.Validate() == nil {
		t.Fatal("username")
	}
	ns = sample()
	ns[0].Identity = "/root/../key"
	if ns.Validate() == nil {
		t.Fatal("identity")
	}
}
func TestNestedPrefixPaginationAndErrors(t *testing.T) {
	s := Store{Prefix: "prod/backup", Bucket: "test", Account: "example", Secret: "neverprint"}
	calls := 0
	s.Transport = transport(func(req *http.Request) (*http.Response, error) {
		calls++
		var body string
		code := 200
		switch calls {
		case 1:
			if req.URL.Query().Get("prefix") != "prod/backup/node/" {
				t.Fatal(req.URL.Path)
			}
			body = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>a+/=</NextContinuationToken></ListBucketResult>"
		case 2:
			if req.URL.Query().Get("continuation-token") != "a+/=" {
				t.Fatal("lost token")
			}
			body = "<ListBucketResult><Contents><Key>prod/backup/node/20261201T000000Z-0000000000000000.tgz.gcm</Key></Contents></ListBucketResult>"
		default:
			code = 403
			body = "<Error><Code>Denied</Code><Message>reject neverprint</Message></Error>"
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	keys, e := s.List("node")
	if e != nil || len(keys) != 1 || !strings.HasPrefix(keys[0], "node/") {
		t.Fatal(e, keys)
	}
	e = s.Download(keys[0], io.Discard)
	if e == nil || !strings.Contains(e.Error(), "Denied reject") || strings.Contains(e.Error(), s.Secret) {
		t.Fatal("unsafe error")
	}
}
func TestLargeStream(t *testing.T) {
	s := Store{Passphrase: "large file regression"}
	var buf bytes.Buffer
	s.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case "PUT":
			io.Copy(&buf, r.Body)
		case "GET":
			if r.URL.RawQuery != "" {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("<ListBucketResult/>"))}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(buf.Bytes()))}, nil
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	key, e := s.Upload("n", io.LimitReader(zeroes{}, 17<<20))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Download(key, io.Discard); e != nil {
		t.Fatal(e)
	}
	buf.Truncate(buf.Len() - 1)
	if s.Download(key, io.Discard) == nil {
		t.Fatal("missing trailer accepted")
	}
}

type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) { clear(p); return len(p), nil }
func TestSkipUnavailableRelayAndQuote(t *testing.T) {
	ns := sample()
	ns[0], ns[1] = ns[1], ns[0]
	line, e := quoteSurge("snell, x.org, 443, psk=a #b, version=5")
	if e != nil || !strings.Contains(line, `psk="a #b"`) {
		t.Fatal(e)
	}
	dir := t.TempDir()
	warned := false
	if e := ns.render(dir, "mihomo", map[string][]row{"exit": {{"name": "old"}}}, func(_, n string) { warned = n == "exit" }); e != nil || !warned {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(dir + "/mihomo.yaml")
	if strings.Contains(string(data), "exit-1") {
		t.Fatal("unbound relay")
	}
}
func TestArchiveBoundsAndCleanup(t *testing.T) {
	if (Store{Prefix: "/one//two///"}).prefix() != "one/two/" {
		t.Fatal("prefix")
	}
	w := ArchiveWriter(io.Discard).(*archiveWriter)
	if w.left != 512<<20 {
		t.Fatal("limit")
	}
	w.left = 1
	if _, e := w.Write([]byte{0}); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte{0}); !errors.Is(e, tooLarge) {
		t.Fatal("limit not enforced")
	}
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	s := Store{Prefix: "/one//two///", Bucket: "test", Account: "example", Passphrase: "test-only passphrase"}
	s.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.URL.Path, "/test/one/two/edge/") {
			t.Fatal(r.URL.Path)
		}
		files, _ := filepath.Glob(root + "/adam-r2-*/*.gcm")
		if len(files) != 1 {
			t.Fatal(files)
		}
		for path, mode := range map[string]os.FileMode{files[0]: 0600, filepath.Dir(files[0]): 0700} {
			st, e := os.Stat(path)
			if e != nil || st.Mode().Perm() != mode {
				t.Fatal("unsafe temporary file")
			}
		}
		return nil, errors.New("offline")
	})
	if _, e := s.Upload("edge", strings.NewReader("data")); e == nil {
		t.Fatal("upload unexpectedly succeeded")
	}
	if files, _ := os.ReadDir(root); len(files) != 0 {
		t.Fatal("staging residue")
	}
}

func TestPerFormatChains(t *testing.T) {
	used := labelSet{}
	if used.claim(" a b ", 1) != "a_b-1" || used.claim("A_b", 1) != "A_b-1-2" {
		t.Fatal(used)
	}
	ns := sample()
	leaf := ns[1]
	leaf.Name = "leaf"
	leaf.Via = "exit"
	ns = Nodes{leaf, ns[1], ns[0]}
	dir := t.TempDir() + "/profiles"
	var warnings []string
	err := ns.ExportWithWarnings(dir, func(n Node, _ []byte, args ...string) ([]byte, error) {
		switch args[2] {
		case "surge":
			return []byte("A = snell, x.org, 80, psk=secret, version=6, mode=invalid\nB = snell, x.org, 81, psk=other, version=6, mode=unshaped, reuse=true, tfo=true\n"), nil
		case "mihomo":
			if n.Name == "exit" {
				return []byte("[]"), nil
			}
			return []byte("- name: origin\n  type: vless\n"), nil
		default:
			return []byte(`[{"type":"vless","tag":"origin"}]`), nil
		}
	}, func(f, n string) { warnings = append(warnings, f+"/"+n) })
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, e := os.ReadFile(dir + "/" + name)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	if b := read("mihomo.yaml"); strings.Contains(b, "leaf") || strings.Contains(b, "exit") || !strings.Contains(strings.Join(warnings, ","), "mihomo/leaf") {
		t.Fatal(b, warnings)
	}
	if b := read("sing-box.json"); !strings.Contains(b, `"detour": "exit-1"`) || !strings.Contains(b, `"detour": "edge-1"`) {
		t.Fatal(b)
	}
	var doc struct{ Proxies []map[string]row }
	if e := yaml.Unmarshal([]byte(read("egern.yaml")), &doc); e != nil {
		t.Fatal(e)
	}
	if len(doc.Proxies) != 3 || len(warnings) != 1 {
		t.Fatal(doc, warnings)
	}
	for i, n := range ns {
		p := doc.Proxies[i]["snell"]
		if p["name"] != n.Name+"-1" || p["port"] != 81 || p["mode"] != "unshaped" || p["version"] != 6 || p["reuse"] != true || p["tfo"] != true {
			t.Fatal(p)
		}
		if n.Via == "" && p["prev_hop"] != nil || n.Via != "" && p["prev_hop"] != n.Via+"-1" {
			t.Fatal(p)
		}
	}
}

func TestEgernSnellOptions(t *testing.T) {
	const base = "snell, x.org, 80, psk=test, version="
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		p := egernProxy("n", base+"6, mode="+mode+", reuse=false, tfo=true")["snell"].(row)
		if p["mode"] != mode || p["reuse"] != false || p["tfo"] != true || p["obfs"] != nil {
			t.Fatal(p)
		}
	}
	for _, params := range []string{"6", "5, mode=default", "1"} {
		p := egernProxy("n", base+params)["snell"].(row)
		if _, ok := p["mode"]; ok {
			t.Fatal(p)
		}
	}
	for _, params := range []string{"0", "7", "6, mode=unknown"} {
		if egernProxy("n", base+params) != nil {
			t.Fatal(params)
		}
	}
}

func TestEgernMissingRelay(t *testing.T) {
	ns := sample()
	leaf := ns[1]
	leaf.Name = "leaf"
	leaf.Via = "exit"
	ns = Nodes{leaf, ns[1], ns[0]}
	for _, missing := range []bool{false, true} {
		dir := t.TempDir()
		groups := map[string][]row{}
		for _, n := range ns {
			groups[n.Name] = []row{{"value": "ss, a.org, 443, encrypt-method=aes-128-gcm, password=test"}}
		}
		if missing {
			groups["edge"] = []row{{"value": "snell, b.org, 80, psk=test, version=7"}}
		}
		var warnings []string
		if err := ns.render(dir, "surge", groups, func(f, n string) { warnings = append(warnings, f+"/"+n) }); err != nil {
			t.Fatal(err)
		}
		b, e := os.ReadFile(dir + "/egern.yaml")
		if e != nil {
			t.Fatal(e)
		}
		if missing {
			if strings.Join(warnings, ",") != "egern/leaf,egern/exit" || strings.Contains(string(b), "-1") || strings.Contains(string(b), "policy_groups") {
				t.Fatal(string(b), warnings)
			}
		} else if len(warnings) > 0 || !strings.Contains(string(b), "prev_hop: edge-1") || !strings.Contains(string(b), "prev_hop: exit-1") {
			t.Fatal(string(b), warnings)
		}
	}
}

func TestMemoryUpgradeAdvisories(t *testing.T) {
	for _, key := range []string{"low_ram_no_swap", "swap_used_high", "zram_zswap_conflict", "swap_priority_order", "xanmod_zram_ready", "sysctl"} {
		var out bytes.Buffer
		e := sample().Run(&out, func(Node, []byte, ...string) ([]byte, error) {
			return []byte(fmt.Sprintf(`{"schema_version":1,"services":{},"memory":{%q:"drift"}}`, key)), nil
		}, "upgrade", false)
		if (e != nil) != (key == "sysctl") || !strings.Contains(out.String(), "memory."+key+"=drift") {
			t.Fatal(key, e, out.String())
		}
	}
}
