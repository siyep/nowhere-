package integrity

import (
	"os"
	"strings"
	"testing"
)

func TestChecksums(t *testing.T) {
	p := t.TempDir() + "/xray"
	os.WriteFile(p, []byte("abc"), 0600)
	d := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	for _, s := range []string{d, d + " *xray", "SHA2-256(xray)= " + d, "SHA256: " + d, "SHA256=" + d, "SHA256:" + d, "SHA256 " + d} {
		if e := VerifyChecksumFile(p, s); e != nil {
			t.Fatal(e, s)
		}
		if VerifyChecksumFile(p, strings.ReplaceAll(s, d, strings.Repeat("0", 64))) == nil {
			t.Fatal("accepted tamper")
		}
	}
	if VerifyChecksumFile(p, d+"  different") == nil {
		t.Fatal("wrong filename")
	}
}
func TestReadOnlyAudit(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"/etc/init.d", "/etc/cron.d", "/bin"} {
		os.MkdirAll(root+d, 0700)
	}
	os.WriteFile(root+"/bin/test", []byte("one"), 0700)
	if e := Init(root, []string{"/bin/test"}); e != nil {
		t.Fatal(e)
	}
	b, e := Read(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"/etc/init.d/new", "/etc/cron.d/new", "/bin/test"} {
		os.WriteFile(root+n, []byte("two"), 0600)
	}
	for range 2 {
		r, e := AuditBaseline(root, b)
		if e != nil || r.OK || len(r.Issues) != 3 {
			t.Fatal(e, r)
		}
	}
	os.WriteFile(root+Path, []byte("{}"), 0600)
	if _, e := Read(root); e == nil {
		t.Fatal("bad baseline")
	}
}

func TestUnitAliases(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/usr/lib/systemd/system", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", root+"/lib"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/lib/systemd/system/new.service", nil, 0644); err != nil {
		t.Fatal(err)
	}
	r, err := AuditBaseline(root, Baseline{})
	if err != nil || len(r.Issues) != 1 || r.Issues[0].Kind != "unit" {
		t.Fatal(r, err)
	}
}
