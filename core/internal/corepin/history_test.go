package corepin

import (
	"errors"
	"os"
	"testing"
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
	if p.Restore(1, func() error { return errors.New("probe failed") }) == nil {
		t.Fatal("health failure ignored")
	}
	check("d")
	if e := p.Restore(2, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	check("b")
	if Check([]byte("a"), "bad") == nil {
		t.Fatal("digest")
	}
}
