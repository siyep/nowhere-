package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
