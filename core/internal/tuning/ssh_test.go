package tuning

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHKeys(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	for _, tc := range []struct{ alg, bits string }{{"ed25519", "256"}, {"rsa", "2048"}, {"ecdsa", "256"}, {"ecdsa", "384"}, {"ecdsa", "521"}} {
		file := filepath.Join(t.TempDir(), "key")
		if out, e := exec.Command("ssh-keygen", "-q", "-t", tc.alg, "-b", tc.bits, "-N", "", "-f", file).CombinedOutput(); e != nil {
			t.Fatal(string(out), e)
		}
		raw, _ := os.ReadFile(file + ".pub")
		key, e := ParseSSHKey(t.Context(), string(raw))
		if e != nil || key.Weak != (tc.alg == "rsa") {
			t.Fatal(e)
		}
		if d, e := addKey(raw, key.Line); e != nil || string(d) != string(raw) {
			t.Fatal("duplicate")
		}
		if _, e := ParseSSHKey(t.Context(), string(raw)+string(raw)); e == nil {
			t.Fatal("accepted two keys")
		}
	}
}
func TestSSHTransaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	s := sshTxn{dir: dir, SSHOptions: SSHOptions{Port: 2222, DisablePassword: true}, Old: []int{22}, Deadline: time.Now().Add(sshWindow)}
	const original = "PasswordAuthentication yes\n"
	if os.WriteFile(path, []byte(original), 0644) != nil || os.Chmod(path, 0644) != nil || s.snapshot(path) != nil || s.save() != nil {
		t.Fatal("backup")
	}
	for _, final := range []bool{false, true} {
		if e := s.writeConfig(final); e != nil {
			t.Fatal(e)
		}
		raw, _ := os.ReadFile(path)
		if !strings.Contains(string(raw), "Port 2222") || strings.Contains(string(raw), "Port 22\n") == final || strings.Contains(string(raw), "PasswordAuthentication no") != final {
			t.Fatal(string(raw))
		}
	}
	for range 2 {
		if e := s.restoreFiles(); e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if string(raw) != original || st.Mode().Perm() != 0644 {
		t.Fatal("restore")
	}
	if os.WriteFile(filepath.Join(dir, digest([]byte(path))), []byte("tampered"), 0600) != nil || s.restoreFiles() == nil {
		t.Fatal("digest")
	}
}
func TestSSHDIncludePrecedence(t *testing.T) {
	sshd, e := exec.LookPath("sshd")
	if e != nil {
		t.Skip("requires sshd")
	}
	dir := t.TempDir()
	path, drop, host := filepath.Join(dir, "config"), filepath.Join(dir, "50-cloud-init.conf"), filepath.Join(dir, "host")
	if err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host).Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(drop, []byte("PasswordAuthentication yes\nPermitRootLogin no\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(host + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseSSHKey(t.Context(), string(key))
	if err != nil {
		t.Fatal(err)
	}
	for _, secure := range []bool{false, true} {
		data := sshConfig([]byte("Include "+drop+"\nPort 22\n"), 32222, []int{22}, secure)
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		for _, mode := range []string{"-t", "-T"} {
			out, e := exec.Command(sshd, mode, "-h", host, "-f", path).CombinedOutput()
			if e != nil {
				if strings.Contains(string(out), "Missing privilege separation directory") {
					t.Skip(string(out))
				}
				t.Fatal(string(out))
			}
			if mode == "-T" {
				if e := checkSSH(string(out), 32222, secure, k); e != nil {
					t.Fatal(e)
				}
				if !secure && !strings.Contains(string(out), "passwordauthentication yes") {
					t.Fatal("password disabled too early")
				}
			}
		}
	}
}
