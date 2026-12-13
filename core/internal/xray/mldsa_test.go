package xray

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

func TestRealityDefaultAndLegacyMLDSA(t *testing.T) {
	for _, kind := range []string{"vision", "xhttp-reality"} {
		t.Run(kind, func(t *testing.T) {
			o := NodeOptions{Type: kind, Port: 443, SNI: "example.org"}
			if err := normalizeNode(&o); err != nil {
				t.Fatal(err)
			}
			n := node{"test", map[string]string{"N_TYPE": kind, "N_PORT": "443", "N_SNI": o.SNI}}
			fragment, err := newNodeFragment(t.Context(), &n, o)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := n.settings["N_PQV"]; ok || bytes.Contains(fragment, []byte("mldsa65Seed")) {
				t.Fatal("ML-DSA must be opt-in")
			}
			// Legacy nodes have a verification key but no separate enable flag.
			for _, key := range []string{"", strings.Repeat("A", 2600)} {
				if key != "" {
					n.settings["N_PQV"] = key
				}
				link, err := nodeLink(n, "server.example.org")
				if err != nil {
					t.Fatal(err)
				}
				u, err := url.Parse(link)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				if q.Has("pqv") != (key != "") || q.Get("pqv") != key || q.Get("support-x25519mlkem768") != "true" {
					t.Fatal("unexpected REALITY verification parameters")
				}
			}
		})
	}
}
