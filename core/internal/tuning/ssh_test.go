package tuning

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
	for _, fail := range []int{0, 1, 2} {
		root := t.TempDir()
		path := filepath.Join(root, "sshd_config")
		old := "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPasswordAuthentication yes\n"
		if err := os.WriteFile(path, []byte(old), 0644); err != nil {
			t.Fatal(err)
		}
		stage := 0
		prepared := false
		recovered := false
		p := sshPlan{path: path, home: root, port: 2222, oldPorts: []int{22},
			prepare: func(undo *[]func() error) error {
				prepared = true
				*undo = append(*undo, func() error { prepared = false; return nil })
				return nil
			},
			apply: func(secure bool) error {
				stage++
				data, _ := os.ReadFile(path)
				if !prepared || !strings.Contains(string(data), "Port 2222") || secure != (stage == 2) || strings.Contains(string(data), "PasswordAuthentication no") != secure {
					t.Fatal("unsafe ordering")
				}
				if fail == stage {
					return errors.New("simulated SSH failure")
				}
				return nil
			}, recover: func() error { recovered = true; return nil }}
		dir, e := p.run(SSHKey{Line: "ssh-ed25519 fixture"})
		backup, _ := os.ReadFile(filepath.Join(dir, "sshd_config"))
		if string(backup) != old {
			t.Fatal("backup")
		}
		data, _ := os.ReadFile(path)
		if fail != 0 {
			if e == nil || string(data) != old || !recovered || prepared {
				t.Fatal("rollback")
			}
			if _, e = os.Stat(filepath.Join(root, ".ssh")); !os.IsNotExist(e) {
				t.Fatal("unexpected key")
			}
		} else {
			if e != nil || stage != 2 {
				t.Fatal(e)
			}
			for name, mode := range map[string]os.FileMode{".ssh": 0700, ".ssh/authorized_keys": 0600} {
				st, e := os.Stat(filepath.Join(root, name))
				if e != nil || st.Mode().Perm() != mode {
					t.Fatal(name)
				}
			}
		}
	}
}
