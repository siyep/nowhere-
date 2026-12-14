package tuning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only a symlink to the test executable is run. No real service is touched.
func init() {
	if filepath.Base(os.Args[0]) != "systemctl" || os.Getenv("ADAM_SSH_TEST_CALLS") == "" {
		return
	}
	f, e := os.OpenFile(os.Getenv("ADAM_SSH_TEST_CALLS"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		os.Exit(2)
	}
	op := strings.Join(os.Args[1:], " ")
	f.WriteString(op + "\n")
	f.Close()
	if op == "start ssh.service" && os.Getenv("SSH_TEST_SUCCESS") == "" || strings.Contains(op, "is-active") || strings.Contains(op, "is-enabled") && !strings.Contains(op, "ssh.socket") {
		os.Exit(1)
	}
	os.Exit(0)
}
func TestSocketRecovery(t *testing.T) {
	dir := t.TempDir()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(exe, filepath.Join(dir, "systemctl")); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir)
	t.Setenv("ADAM_SSH_TEST_CALLS", dir+"/calls")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	s := sshTxn{}
	s.m.Control.Init = "systemd"
	ctx := t.Context()
	if s.detect(ctx) == nil || s.Socket.Name != "ssh.socket" || !s.Socket.Enabled {
		t.Fatal("missed enabled socket")
	}
	s.Socket.Active = true
	t.Setenv("SSH_TEST_SUCCESS", "yes")
	if e = s.switchService(ctx); e != nil {
		t.Fatal(e)
	}
	if e = s.persistService(ctx); e != nil {
		t.Fatal(e)
	}
	calls, _ := os.ReadFile(dir + "/calls")
	if !strings.Contains(string(calls), "disable ssh.socket\nenable ssh.service\ndaemon-reload\n") {
		t.Fatal(string(calls))
	}
	t.Setenv("SSH_TEST_SUCCESS", "")
	if s.switchService(ctx) == nil {
		t.Fatal("ignored start failure")
	}
	if e = s.recoverService(ctx); e != nil {
		t.Fatal(e)
	}
	calls, _ = os.ReadFile(dir + "/calls")
	if !strings.Contains(string(calls), "stop ssh.socket\nstop ssh.service\nstart ssh.service\n") || !strings.HasSuffix(string(calls), "start ssh.socket\n") {
		t.Fatal(string(calls))
	}
}
