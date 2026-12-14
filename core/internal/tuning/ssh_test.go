package tuning

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"golang.org/x/crypto/ssh"
	"math/big"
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
func TestSSHPreflight(t *testing.T) {
	if !SSHPort(22) || SSHPort(23) || SSHPort(1023) || !SSHPort(1024) || !SSHPort(65535) || SSHPort(65536) {
		t.Fatal("port")
	}
	raw := "port 22\nport 2022\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:2022"
	if checkListeners(raw, []int{2022, 22}) != nil || checkListeners(raw, []int{2022}) == nil || checkListeners(strings.Replace(raw, "[::]", "[::1]", 1), []int{22, 2022}) == nil {
		t.Fatal("listen")
	}
	if addresses(raw, 22)[0] != "::1" {
		t.Fatal("IPv6")
	}
	if !restrictive("chain input { type filter hook input priority 0; policy drop; }") || !restrictive("-A INPUT -j REJECT") || restrictive("-P INPUT ACCEPT") {
		t.Fatal("firewall")
	}
	if !ShadowLocked("user:x\nroot:!locked:") || ShadowLocked("root:x:") {
		t.Fatal("shadow")
	}
	list := "ssh_port_t tcp 22, 2200-2222\nother_t tcp 3333"
	if selinuxType(list, 2202) != "ssh_port_t" || selinuxType(list, 3333) != "other_t" || selinuxType(list, 3334) != "" {
		t.Fatal("SELinux")
	}
	if string(commentPorts([]byte("Port=22\n# Port 33\n"))) != "# Adam replaced: Port=22\n# Port 33\n" {
		t.Fatal("include")
	}
}

func TestSSHKeyBoundary(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ssh.NewPublicKey(pub)
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	parsed, err := ParseSSHKey(t.Context(), raw+" demo\x1b\tcomment\n")
	if err != nil || parsed.Line != raw+" democomment" || parsed.Fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatal("comment or fingerprint", err)
	}
	line, e := addKey(nil, parsed.Line)
	if e != nil || string(line) != parsed.Line+"\n" {
		t.Fatal("leading newline")
	}
	restricted := "restrict " + raw + " limited\n"
	if _, e = addKey([]byte(restricted), parsed.Line); e == nil {
		t.Fatal("restricted key bypass")
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	cert := ssh.Certificate{Key: key, CertType: ssh.UserCert}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{raw + "\x00", raw + "\n\n", restricted, raw + strings.Repeat(" ", 16384), string(ssh.MarshalAuthorizedKey(&cert)), strings.Replace(raw, "ssh-ed25519", "ssh-rsa", 1)} {
		if _, e = ParseSSHKey(t.Context(), bad); e == nil {
			t.Fatal("invalid key accepted")
		}
	}
	for _, bits := range []int{1024, 2048, 3071, 3072} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.Add(n, big.NewInt(1))
		r, _ := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
		k, e := ParseSSHKey(t.Context(), string(ssh.MarshalAuthorizedKey(r)))
		if (e != nil) != (bits < 2048) || k.Weak != (bits >= 2048 && bits < 3072) {
			t.Fatal(bits, e)
		}
	}
}
func TestSSHPolicyRerun(t *testing.T) {
	if !firstInclude([]byte("# comment\n Include /etc/ssh/sshd_config.d/*.conf\n")) || firstInclude([]byte("Port 22\nInclude /etc/ssh/sshd_config.d/*.conf")) || !authConflict([]byte("PasswordAuthentication yes")) {
		t.Fatal("drop-in precedence")
	}
	for _, secure := range []bool{true, false} {
		data := sshConfig(nil, 2222, nil, secure)
		if !bytes.Equal(data, sshConfig(data, 2222, nil, secure)) || strings.Contains(string(data), "ChallengeResponse") || strings.Contains(string(data), "PasswordAuthentication no") != secure {
			t.Fatal("marker")
		}
	}
	raw := "port 2222\npermitemptypasswords no\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password\nauthorizedkeysfile .ssh/authorized_keys\n"
	k := SSHKey{Line: "ssh-ed25519 fixture"}
	for _, value := range []string{"", "any", "publickey"} {
		if checkSSH(raw+"authenticationmethods "+value, 2222, true, k) != nil {
			t.Fatal(value)
		}
	}
	for _, value := range []string{"forcecommand /bin/false", "denyusers root", "allowgroups staff", "permitemptypasswords yes", "authenticationmethods publickey,password", "passwordauthentication yes", "authorizedkeysfile none"} {
		if checkSSH(raw+value, 2222, true, k) == nil {
			t.Fatal(value)
		}
	}
}
