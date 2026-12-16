package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServiceEnvPermissionsByInitSystem(t *testing.T) {
	root := t.TempDir()
	envPath := filepath.Join(root, "etc/nowhere/.service.env")
	if err := os.MkdirAll(filepath.Dir(envPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("NOWHERE_PORTAL=\"portal://test\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envPath, 0o640); err != nil {
		t.Fatal(err)
	}

	hasServiceEnvIssue := func(issues []string) bool {
		for _, item := range issues {
			if strings.Contains(item, ".service.env") {
				return true
			}
		}
		return false
	}

	t.Setenv("SVC_INIT_OVERRIDE", "openrc")
	repOpenRC := Collect(Options{RootPrefix: root})
	if hasServiceEnvIssue(repOpenRC.PermIssues) {
		t.Fatalf("openrc should allow 0640 on .service.env, got issues: %v", repOpenRC.PermIssues)
	}

	t.Setenv("SVC_INIT_OVERRIDE", "none")
	repNone := Collect(Options{RootPrefix: root})
	if hasServiceEnvIssue(repNone.PermIssues) {
		t.Fatalf("init=none should allow 0640 on .service.env, got issues: %v", repNone.PermIssues)
	}

	t.Setenv("SVC_INIT_OVERRIDE", "systemd")
	repSystemd := Collect(Options{RootPrefix: root})
	if !hasServiceEnvIssue(repSystemd.PermIssues) {
		t.Fatalf("systemd should flag 0640 on .service.env, got issues: %v", repSystemd.PermIssues)
	}
}

func TestMemoryPermissions(t *testing.T) {
	root := t.TempDir()
	rooted := func(p string) string { return filepath.Join(root, p) }
	dir := rooted("/var/lib/adam/memory-backups")
	file := rooted("/swapfile.adam")
	if e := os.MkdirAll(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(file, nil, 0644); e != nil {
		t.Fatal(e)
	}
	for p, mode := range map[string]os.FileMode{dir: 0755, file: 0644} {
		if e := os.Chmod(p, mode); e != nil {
			t.Fatal(e)
		}
	}
	if issues := permissionIssues(rooted, "systemd"); len(issues) != 2 {
		t.Fatal(issues)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(file, 0600); e != nil {
		t.Fatal(e)
	}
	want := 2
	if os.Geteuid() == 0 {
		want = 0
	}
	if issues := permissionIssues(rooted, "systemd"); len(issues) != want {
		t.Fatal(issues)
	}
}

func TestAuditPrivateFiles(t *testing.T) {
	root := t.TempDir()
	rooted := func(path string) string { return filepath.Join(root, path) }
	for _, p := range []string{"/etc/adam/notify.json", "/var/lib/adam/notify-state.json", "/var/lib/adam/integrity.json", "/etc/adam/snell.sha256", "/etc/adam/fleet-baseline.json"} {
		if err := os.MkdirAll(filepath.Dir(rooted(p)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rooted(p), nil, 0400); err != nil {
			t.Fatal(err)
		}
	}
	if got := permissionIssues(rooted, "systemd"); len(got) != 5 {
		t.Fatal(got)
	}
}

func TestSmokeSSHPort(t *testing.T) {
	for _, c := range []struct {
		ports []int
		conn  string
		want  int
	}{
		{[]int{60000, 62000}, "a b c 60000", 62000},
		{[]int{22, 60000}, "a b c 60000", 22},
		{[]int{60000}, "a b c 22", 60000},
		{nil, "a b c 60222", 60222},
		{nil, "a b c 99999", 0},
	} {
		if p := smokeSSHPort(c.ports, c.conn); p != c.want {
			t.Fatal(c, p)
		}
	}
}
