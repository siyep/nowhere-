package main

import (
	"context"
	"errors"
	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationArchive(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	for _, p := range []string{"etc/adam-realm/rules/a.env", "etc/adam-xray/adam-xray.env"} {
		if e := config.WriteSafeEnvAtomic(src+"/"+p, map[string]string{"XRAY_PUBLIC_HOST": "192.0.2.1", "N_UUID": "keep", "N_UP_ADDR": "192.0.2.1", "RULE_RHOST": "198.51.100.1"}, 0700, 0600); e != nil {
			t.Fatal(e)
		}
	}
	a, e := backup.Create(src, t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	out, e := migratedArchive(t.TempDir(), a, "203.0.113.10", &ports.RestoreNetwork{})
	if e != nil {
		t.Fatal(e)
	}
	if e = backup.ExtractValidated(out, dst); e != nil {
		t.Fatal(e)
	}
	v, e := config.ParseSafeEnvFile(dst+"/etc/adam-xray/adam-xray.env", nil)
	if e != nil || v["N_UUID"] != "keep" || v["N_UP_ADDR"] != "203.0.113.10" || v["RULE_RHOST"] != "198.51.100.1" {
		t.Fatal(e, v)
	}
	if _, e = os.Stat(src + "/etc/adam-xray/adam-xray.env"); e != nil {
		t.Fatal(e)
	}
}
func TestMigrationBindings(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"etc/adam-xray/conf.d/10-in-a.json": `{"inbounds":[{"listen":"192.0.2.1","streamSettings":{"sockopt":{"interface":"eth0"}}},{"listen":"127.0.0.1"}],"outbounds":[{"sendThrough":"192.0.2.1","settings":{"address":"192.0.2.1"}}]}`,
		"etc/adam-realm/config.toml":        "listen = \"192.0.2.1:123\"\nremote = \"192.0.2.1:321\"\ninterface = \"eth0\"\n",
		"etc/snell/snell-server.conf":       "listen = 192.0.2.1:123\negress-interface = eth0\npsk = unchanged\n",
	}
	for name, data := range files {
		path := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		os.WriteFile(path, []byte(data), 0600)
	}
	if e := rebind(root, "203.0.113.1", "10.0.0.2", "ens3"); e != nil {
		t.Fatal(e)
	}
	for name := range files {
		b, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || !strings.Contains(string(b), "ens3") || !strings.Contains(string(b), "10.0.0.2") {
			t.Fatal(name, e)
		}
		if strings.HasSuffix(name, "json") && (!strings.Contains(string(b), "127.0.0.1") || !strings.Contains(string(b), "192.0.2.1")) {
			t.Fatal("rewrote peer")
		}
	}
}
func TestRestoreSSHAndArchiveScope(t *testing.T) {
	ctx := context.Background()
	sentinel := errors.New("simulated firewall failure")
	if e := guardSSH(ctx, []int{22}, func(_ context.Context, r ports.Registry) error {
		plan, e := r.BuildSyncCommands("ufw")
		if e != nil || len(plan) != 1 || plan[0][2] != "22/tcp" {
			t.Fatal(plan, e)
		}
		return sentinel
	}); !errors.Is(e, sentinel) {
		t.Fatal("unsafe continuation")
	}
	src := t.TempDir()
	for _, p := range []string{"etc/adam-xray/adam-xray.env", "etc/ssh/sshd_config", "etc/iptables/rules.v4", "opt/adam-xray/xray", "usr/local/bin/snell-server", "etc/adam-xray/xray"} {
		path := filepath.Join(src, p)
		os.MkdirAll(filepath.Dir(path), 0700)
		os.WriteFile(path, []byte("XRAY_PUBLIC_HOST=\"keep\"\n"), 0600)
	}
	a, e := backup.Create(src, t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	dst := t.TempDir()
	if e = backup.RestoreValidated(a, dst, func(names []string) error {
		for _, name := range names {
			if name != "etc/adam-xray/adam-xray.env" {
				t.Fatal(name)
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
func TestMissingCoresUseDestinationInstallers(t *testing.T) {
	root := t.TempDir()
	names := []string{"etc/adam-xray/nodes/a.env", "etc/adam-xray/conf.d/00-base.json", "etc/adam-realm/rules/r.env", "etc/snell/snell-server.conf", "etc/nowhere/role", "opt/adam-xray/xray-linux-amd64"}
	var got []string
	install := func(name, tag string) error { got = append(got, name); return nil }
	if e := installMissing(root, names, install); e != nil || strings.Join(got, ",") != "xray,realm,snell,nowhere" {
		t.Fatal(got, e)
	}
	os.MkdirAll(root+"/opt/adam-xray", 0700)
	os.WriteFile(root+"/opt/adam-xray/xray", []byte("native fixture"), 0700)
	got = nil
	if e := installMissing(root, names, install); e != nil || strings.Join(got, ",") != "realm,snell,nowhere" {
		t.Fatal(got, e)
	}
}
func TestMigrationPublicAddress(t *testing.T) {
	for _, ip := range []string{"10.1.2.3", "192.168.3.1", "172.20.1.1", "fd00::1", "::ffff:10.1.1.1", "::1", "127.0.0.1"} {
		if _, err := migrationIP(ip); err == nil {
			t.Fatal(ip)
		}
	}
}
func TestPrivateArchiveFailedWrite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	stop := errors.New("write failed")
	err := privateArchive(func(w io.Writer) error {
		files, _ := filepath.Glob(dir + "/adam-check-*/*.tgz")
		if len(files) != 1 {
			t.Fatal(files)
		}
		for path, mode := range map[string]os.FileMode{files[0]: 0600, filepath.Dir(files[0]): 0700} {
			if st, e := os.Stat(path); e != nil || st.Mode().Perm() != mode {
				t.Fatal(path, st, e)
			}
		}
		return stop
	}, func(*os.File) error { t.Fatal("invalid archive consumed"); return nil })
	if ls, e := os.ReadDir(dir); e != nil || len(ls) != 0 || !errors.Is(err, stop) {
		t.Fatal(ls, e, err)
	}
}
