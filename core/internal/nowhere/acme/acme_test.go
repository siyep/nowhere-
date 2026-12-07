package acme

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcmeInstalled(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ACME_HOME", dir)

	if _, _, err := AcmeInstalled(); err == nil || !strings.Contains(err.Error(), "acme.sh") {
		t.Fatalf("expected missing acme.sh error, got %v", err)
	}

	bin := filepath.Join(dir, "acme.sh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AcmeInstalled(); err == nil {
		t.Fatalf("expected non-executable acme.sh to fail")
	}

	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	home, gotBin, err := AcmeInstalled()
	if err != nil {
		t.Fatalf("expected executable acme.sh to succeed, got %v", err)
	}
	if home != dir || gotBin != bin {
		t.Fatalf("got (%q, %q), want (%q, %q)", home, gotBin, dir, bin)
	}
}
