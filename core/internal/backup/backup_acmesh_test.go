package backup

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func writeAcmeTestTarGz(t *testing.T, archivePath string, files map[string]string) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateArchiveAllowsAcmeDomainCertsAndRejectsDotfiles(t *testing.T) {
	tmp := t.TempDir()
	goodArchive := filepath.Join(tmp, "acmesh-certs.tar.gz")
	writeAcmeTestTarGz(t, goodArchive, map[string]string{
		"etc/nowhere/certs/portal.example.invalid/fullchain.pem": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
		"etc/nowhere/certs/portal.example.invalid/privkey.pem":   "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
	})
	if err := ValidateArchive(goodArchive); err != nil {
		t.Fatalf("ValidateArchive rejected acme.sh domain certs: %v", err)
	}

	dest := filepath.Join(tmp, "restore-root")
	if err := ExtractValidated(goodArchive, dest); err != nil {
		t.Fatalf("ExtractValidated failed for acme.sh domain certs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "etc/nowhere/certs/portal.example.invalid/fullchain.pem")); err != nil {
		t.Fatalf("restored domain fullchain.pem missing: %v", err)
	}

	badLock := filepath.Join(tmp, "bad-lock.tar.gz")
	writeAcmeTestTarGz(t, badLock, map[string]string{
		"etc/nowhere/certs/.pair.lock": "lock",
	})
	if err := ValidateArchive(badLock); err == nil {
		t.Fatalf("ValidateArchive should reject .pair.lock")
	}

	badDotDir := filepath.Join(tmp, "bad-dotdir.tar.gz")
	writeAcmeTestTarGz(t, badDotDir, map[string]string{
		"etc/nowhere/certs/.hidden/fullchain.pem": "bad",
	})
	if err := ValidateArchive(badDotDir); err == nil {
		t.Fatalf("ValidateArchive should reject dot-prefixed cert directories")
	}
}
