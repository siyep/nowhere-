package main

import (
	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/config"
	"os"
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
	out, e := migratedArchive(t.TempDir(), a, "203.0.113.10")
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
