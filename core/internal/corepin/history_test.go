package corepin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPair(t *testing.T) {
	d := t.TempDir()
	p := Layout{d + "/xray", d + "/etc", d + "/history"}
	os.Mkdir(p.Dir, 0700)
	files := []string{p.Bin, p.Dir + "/config", d + "/geoip.dat", d + "/geosite.dat"}
	for _, v := range []string{"a", "b", "c", "d"} {
		for _, f := range files {
			if e := os.WriteFile(f, []byte(v), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if v != "d" {
			if _, e := p.snapshot(); e != nil {
				t.Fatal(e)
			}
			p.prune()
		}
	}
	if len(p.List()) != 2 {
		t.Fatal("retention")
	}
	check := func(v string) {
		for _, f := range files {
			b, _ := os.ReadFile(f)
			if string(b) != v {
				t.Fatal(f, string(b))
			}
		}
	}
	if p.Restore(1, func() error { return nil }, func() error { return errors.New("probe failed") }) == nil {
		t.Fatal("health failure ignored")
	}
	check("d")
	if e := p.Restore(2, func() error { return nil }, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	check("b")
	if Check([]byte("a"), "bad") == nil {
		t.Fatal("digest")
	}
}

func TestRejectedCandidatesLeaveHistoryUntouched(t *testing.T) {
	d := t.TempDir()
	p := Layout{d + "/bin", d + "/etc", d + "/history"}
	os.WriteFile(p.Bin, []byte("old"), 0700)
	if _, e := p.snapshot(); e != nil {
		t.Fatal(e)
	}
	before := p.List()
	for _, hash := range []string{"", "incorrect", strings.Repeat("0", 64)} {
		if e := p.before(Strict(context.Background(), hash), "snell", p.Bin); e == nil || !strings.Contains(e.Error(), "SHA-256") {
			t.Fatal(e)
		}
		if !slices.Equal(p.List(), before) {
			t.Fatal("modified history")
		}
	}
}
func TestObserveDaemon(t *testing.T) {
	for _, v := range []struct {
		cmd string
		ok  bool
	}{{"false", false}, {"true", false}, {"sleep", true}} {
		cmd := exec.Command(v.cmd, "2")
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		if (observe(context.Background(), cmd, 100*time.Millisecond) == nil) != v.ok {
			t.Fatal(v.cmd)
		}
	}
}
func TestWholeDirectoryRecovery(t *testing.T) {
	d := t.TempDir()
	p := Layout{d + "/xray", d + "/etc", d + "/history"}
	os.Mkdir(p.Dir, 0700)
	os.WriteFile(p.Bin, []byte("original"), 0700)
	os.Symlink("../archive/example.pem", p.Dir+"/fullchain.pem")
	if _, e := p.snapshot(); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(p.Dir+"/stale", nil, 0600)
	os.Remove(p.Dir + "/fullchain.pem")
	var order string
	if e := p.Restore(1, func() error { order += "stop"; return nil }, func() error {
		order += "probe"
		if _, e := os.Stat(p.Dir + "/stale"); !os.IsNotExist(e) {
			t.Fatal("stale file")
		}
		if target, e := os.Readlink(p.Dir + "/fullchain.pem"); e != nil || target != "../archive/example.pem" {
			t.Fatal(e)
		}
		return nil
	}); e != nil || order != "stopprobe" {
		t.Fatal(e, order)
	}
	if p.files()[2] != d+"/geoip.dat" || p.files()[3] != d+"/geosite.dat" {
		t.Fatal("asset location")
	}
}

func TestXrayPreflight(t *testing.T) {
	d := t.TempDir()
	p := Layout{d + "/xray", d + "/etc", d + "/history"}
	os.MkdirAll(p.Dir+"/conf.d", 0700)
	os.WriteFile(p.Bin, []byte("live"), 0700)
	for _, mode := range []string{"config.json", "conf.d/00-base.json"} {
		f := p.Dir + "/" + mode
		if e := os.WriteFile(f, []byte("{"), 0600); e != nil {
			t.Fatal(e)
		}
		candidate := os.Getenv("ADAM_TEST_XRAY")
		if candidate == "" {
			candidate = "/bin/false"
		}
		if e := p.before(Strict(context.Background(), strings.Repeat("0", 64)), "xray", candidate); e == nil || !strings.Contains(e.Error(), "SHA-256") {
			t.Fatal(e)
		}
		if e := p.before(context.Background(), "xray", candidate); e == nil || !strings.Contains(e.Error(), "configuration validation failed") || len(p.List()) != 0 {
			t.Fatal(e, p.List())
		}
		os.WriteFile(f, []byte("{}"), 0600)
	}
	candidate := os.Getenv("ADAM_TEST_XRAY")
	if candidate == "" {
		candidate = "/bin/true"
	}
	if e := p.before(context.Background(), "xray", candidate); e != nil || len(p.List()) != 1 {
		t.Fatal(e)
	}
}

// CI runs this test binary under sudo unshare --net. The smoke child must
// get its own, different network namespace before it can start serving.
func TestRealNetworkNamespace(t *testing.T) {
	if os.Getenv("ADAM_NAMESPACE_TEST") != "1" {
		t.Skip("requires CAP_SYS_ADMIN")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	if e = smoke(context.Background(), exe, "-test.run=^TestNetworkNamespaceChild$"); e != nil {
		t.Fatal(e)
	}
}
func TestNetworkNamespaceChild(t *testing.T) {
	if os.Getenv("PATH") != "/usr/sbin:/usr/bin:/sbin:/bin" || !strings.HasPrefix(filepath.Base(mustWD()), "adam-probe-") {
		t.Skip("smoke subprocess only")
	}
	child, e := os.Stat("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	parent, e := os.Stat(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if e != nil || os.SameFile(child, parent) {
		t.Fatal("namespace not isolated", e)
	}
	time.Sleep(5 * time.Second)
}
func mustWD() string { d, _ := os.Getwd(); return d }
func TestRestoreStagingNeverEntersHistory(t *testing.T) {
	d := t.TempDir()
	p := Layout{d + "/bin", d + "/etc", d + "/history"}
	os.Mkdir(p.Dir, 0700)
	os.WriteFile(p.Bin, []byte("old"), 0700)
	for range 2 {
		if _, e := p.snapshot(); e != nil {
			t.Fatal(e)
		}
	}
	before := p.List()
	for _, name := range []string{".restore-staging", ".restore-staging-123", ".stage-xxx", "g-garbage"} {
		os.Mkdir(filepath.Join(p.Root, name), 0700)
	}
	if e := p.prune(); e != nil || !slices.Equal(before, p.List()) {
		t.Fatal(e, p.List())
	}
	if e := p.Restore(1, func() error { return nil }, func() error {
		staged, _ := filepath.Glob(p.Root + "/.restore-staging-*")
		if len(staged) != 2 || !slices.Equal(before, p.List()) {
			t.Fatal("staging published before health check")
		}
		return nil
	}); e != nil || len(p.List()) != 2 {
		t.Fatal(e)
	}
}
