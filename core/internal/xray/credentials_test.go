package xray

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportCredentials(t *testing.T) {
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c := Credentials{Port: 9443, Type: "vision", UUID: "12345678-abcd-40ef-8123-123456789abc", PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), ShortIDs: []string{"aabb", "ff"}, Dest: "backend.example.org:8443", Names: []string{"edge.example.org", "other.example.org"}}
	if err := c.validate(t.Context(), "vision", "", true, true); err != nil {
		t.Fatal(err)
	}
	n := node{"test", map[string]string{"N_TYPE": "vision", "N_PORT": "9443"}}
	raw, err := newNodeFragment(t.Context(), &n, NodeOptions{Type: "vision", Port: 9443, SNI: c.Names[0], Credentials: &c})
	if err != nil {
		t.Fatal(err)
	}
	if n.settings["N_PBK"] != base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) || n.settings["N_SIDS"] != "aabb,ff" {
		t.Fatal("key mismatch")
	}
	after, err := reconcileReality(n, raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeCredentials(after, "test")
	if err != nil || got.UUID != c.UUID || got.PrivateKey != c.PrivateKey || got.Port != c.Port || len(got.Names) != 2 || got.Dest != c.Dest {
		t.Fatal("migration lost credentials", err)
	}
	state, _ := json.Marshal(n.settings)
	if strings.Contains(string(state), c.PrivateKey) {
		t.Fatal("private key in metadata")
	}
	for _, bad := range []Credentials{{UUID: "invalid"}, {ShortIDs: []string{"abc"}}, {PrivateKey: "bad"}, {Names: []string{"bad host"}}, {Password: "abc"}, {Dest: "localhost:70000"}} {
		if bad.validate(t.Context(), "vision", "", true, true) == nil {
			t.Fatal("invalid credential accepted")
		}
	}
}

func TestSSCredentialSources(t *testing.T) {
	const tag = "old"
	pass := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	raw := []byte(`{"inbounds":[{"tag":"old","protocol":"shadowsocks","port":18443,"settings":{"method":"2022-blake3-aes-128-gcm","password":"` + pass + `"}}]}`)
	t.Setenv("TEST_ADAM_PROFILE", string(raw))
	file := filepath.Join(t.TempDir(), "backup.tgz")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if tw.WriteHeader(&tar.Header{Name: "etc/adam-xray/conf.d/10-in-old.json", Mode: 0600, Size: int64(len(raw))}) != nil {
		t.Fatal("header")
	}
	if _, err = tw.Write(raw); err != nil || tw.Close() != nil || gz.Close() != nil || f.Close() != nil {
		t.Fatal("write")
	}
	for _, source := range []string{"env:TEST_ADAM_PROFILE", "backup:" + file} {
		c, e := ReadCredentials(source, tag)
		if e != nil || c.Port != 18443 || c.Password != pass || c.validate(t.Context(), c.Type, c.Method, false, false) != nil {
			t.Fatal("bad SS2022 import", e)
		}
		c.Password = pass + "="
		if c.validate(t.Context(), c.Type, c.Method, false, false) == nil {
			t.Fatal("invalid PSK accepted")
		}
	}
}

func TestSplitCredentialSource(t *testing.T) {
	raw := []byte(`{"inbounds":[{"tag":"edge","protocol":"vless","settings":{"clients":[{"id":"12345678-abcd-40ef-8123-123456789abc"}]}},{"tag":"edge:up","protocol":"vless","port":9443},{"tag":"edge:down","protocol":"vless","port":9444,"streamSettings":{"security":"reality","realitySettings":{"target":"demo.invalid:443","privateKey":"example"}}}]}`)
	c, e := decodeCredentials(raw, "edge")
	if e != nil || c.Port != 9443 || c.UUID == "" || c.PrivateKey != "example" || c.Dest != "demo.invalid:443" {
		t.Fatal("lost split frontend fields", e)
	}
}
