package ports

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSnellLocalOnlySkipsPublicFirewallSync(t *testing.T) {
	dir := t.TempDir()
	extraDir := filepath.Join(dir, "ports")
	if err := os.MkdirAll(extraDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(dir, "snell-server.conf")
	if err := os.WriteFile(mainConf, []byte("[snell-server]\nlisten = 127.0.0.1:20000\nmode = unsafe-raw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"20001.conf": "[snell-server]\nlisten = [::1]:20001\n",
		"20002.conf": "[snell-server]\nlisten = 10.0.0.5:20002\n",
		"20003.conf": "[snell-server]\nlisten = 0.0.0.0:20003,[::]:20003\n",
	} {
		if err := os.WriteFile(filepath.Join(extraDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reg := Collect(Paths{SnellConf: mainConf, SnellPortDir: extraDir, SSHPorts: []int{22}})

	if owner, busy := reg.CheckConflict(20000, "tcp", ""); !busy || owner != "snell" {
		t.Fatalf("expected loopback port 20000 to remain reserved for conflict checks, got busy=%v owner=%q", busy, owner)
	}

	csv, err := reg.WriteReservedPorts(filepath.Join(dir, "99-reserved.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if csv != "20000,20001,20002,20003" {
		t.Fatalf("WriteReservedPorts = %q, want all Snell ports reserved", csv)
	}

	for _, backend := range []string{"ufw", "firewalld"} {
		cmds, err := reg.BuildSyncCommands(backend)
		if err != nil {
			t.Fatalf("BuildSyncCommands(%s) failed: %v", backend, err)
		}
		var flat []string
		for _, cmd := range cmds {
			flat = append(flat, strings.Join(cmd, " "))
		}
		joined := strings.Join(flat, "\n")
		if !strings.Contains(joined, "20003/tcp") {
			t.Fatalf("%s commands missing public port 20003/tcp:\n%s", backend, joined)
		}
		for _, privatePort := range []string{"20000/tcp", "20001/tcp", "20002/tcp"} {
			if strings.Contains(joined, privatePort) {
				t.Fatalf("%s commands unexpectedly opened local-only port %s:\n%s", backend, privatePort, joined)
			}
		}
		if !slices.ContainsFunc(flat, func(s string) bool { return strings.Contains(s, "22/tcp") }) {
			t.Fatalf("%s commands missing SSH 22/tcp", backend)
		}
	}
}

func TestRestoreLiveSSHZone(t *testing.T) {
	var ssh []int
	readLiveSSH("203.0.113.1 40001 10.1.1.2 60000", `LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))
LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("httpd",pid=2,fd=4))`, func(s string) { ssh = append(ssh, portNumber(s)) })
	if !slices.Equal(ssh, []int{60000, 22}) {
		t.Fatal(ssh)
	}
	r := Collect(Paths{SSHPorts: ssh})
	plan, e := r.zoneCommands("external")
	if e != nil || len(plan) != 4 {
		t.Fatal(plan, e)
	}
	for i, c := range plan {
		if c[1] != "--zone=external" || slices.Contains(c, "--permanent") != (i%2 == 1) || slices.Contains(c, "--reload") {
			t.Fatal(c)
		}
	}
	if _, e = r.zoneCommands("no zone"); e == nil {
		t.Fatal("invalid zone accepted")
	}
}

func TestSnellBindingsLegacyIPv6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snell-server.conf")
	data := "listen = ::0:19120, [::1]:19121, 127.0.0.1:19122, ::0:0, ::0:65536, bad:19123, ::0:invalid\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got := SnellBindings(Paths{SnellConf: path})
	want := []netip.AddrPort{netip.MustParseAddrPort("[::]:19120"), netip.MustParseAddrPort("[::1]:19121"), netip.MustParseAddrPort("127.0.0.1:19122")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
