package acme

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWildcardLineage(t *testing.T) {
	d := t.TempDir()
	dir := filepath.Join(d, "other.example.org")
	os.Mkdir(dir, 0700)
	pub, key, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	c := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.org", "*.example.org"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 30 * time.Hour)}
	der, _ := x509.CreateCertificate(nil, &c, &c, pub, key)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	for file, b := range map[string]pem.Block{"fullchain.pem": {Type: "CERTIFICATE", Bytes: der}, "privkey.pem": {Type: "PRIVATE KEY", Bytes: pk}} {
		if e := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(&b), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, h := range []string{"example.org", "one.example.org", "one.two.example.org", "bad.org"} {
		got := findLineage(d, Certificate{}, h, "example.org")
		if (got.Chain != "") != (h == "example.org" || h == "one.example.org") {
			t.Fatal(h)
		}
	}
}
