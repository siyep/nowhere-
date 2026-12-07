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
