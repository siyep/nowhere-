package config

import (
	"os"
	"testing"
)

func TestPrivateFile(t *testing.T) {
	p := t.TempDir() + "/file"
	if err := os.WriteFile(p, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadPrivateFile(p, 7); err != nil || string(b) != "private" {
		t.Fatal(err)
	}
	if _, err := ReadPrivateFile(p, 6); err == nil {
		t.Fatal("accepted oversized file")
	}
	if err := os.Symlink(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateFile(p+".link", 7); err == nil {
		t.Fatal("followed symlink")
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(p, 65534, -1); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPrivateFile(p, 7); err == nil {
			t.Fatal("accepted wrong owner")
		}
	}
}
