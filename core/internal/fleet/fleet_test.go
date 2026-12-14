package fleet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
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
			return []byte(`{"schema_version":1,"services":{"xray":{"installed":true,"state":"secret"}},"password":"secret"}`), nil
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
	if e := ns.Run(&out, r, "status", false); e != nil || strings.Contains(out.String(), "secret") {
		t.Fatal(e, out.String())
	}
	dir := t.TempDir() + "/new"
	if e := ns.Export(dir, r); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]string{"egern.yaml": "other", "surge.conf": "underlying-proxy=edge-1", "mihomo.yaml": "dialer-proxy: edge-1", "sing-box.json": `"detour": "edge-1"`} {
		p := dir + "/" + k
		b, e := os.ReadFile(p)
		if e != nil || !strings.Contains(string(b), v) || k == "egern.yaml" && strings.Contains(string(b), "secret") {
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
	key, e := s.Upload("edge", []byte("confidential"))
	if e != nil || !deleted || bytes.Contains(body, []byte("confidential")) {
		t.Fatal(e)
	}
	b, e := s.Download(key)
	if e != nil || string(b) != "confidential" {
		t.Fatal(e)
	}
	body[31] ^= 1
	if _, e = s.Download(key); e == nil {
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
