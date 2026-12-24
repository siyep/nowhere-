package snell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStubDNS(t *testing.T) {
	const fallback = "8.8.8.8, 1.1.1.1"
	for input, want := range map[string]string{
		"nameserver 0.0.0.0": fallback, "nameserver ::": fallback, "nameserver ::ffff:0.0.0.0": fallback,
		"": "", "# nameserver 127.0.0.53\nsearch localhost\n": "",
		"nameserver 10.0.0.2\nnameserver 127.0.0.1": "",
		"nameserver 2001:db8::53":                   "", "nameserver 127.0.0.53\n": fallback,
		"search test\n nameserver\t::1 ; local":                   fallback,
		"nameserver invalid\nnameserver ::ffff:127.0.0.11#docker": fallback,
	} {
		if got := stubDNS(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}

func TestDNSInputs(t *testing.T) {
	for _, s := range []string{"", "  ", "-", " - ", " none ", "None", "8.8.8.8,1.1.1.1", "fd00::1", "192.168.1.1"} {
		if !ValidDNSServers(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "ff02::1", "::ffff:239.0.0.1", "::ffff:8.8.8.8%eth0",
		"127.0.0.53", "127.1.2.3", "::1", "::ffff:127.0.0.1", "9.9.9.9,fe80::1%eth0", "1.1.1.1,localhost"} {
		if ValidDNSServers(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestDNSCanonicalOrder(t *testing.T) {
	got, err := normalizeDNSServers(" ::ffff:9.9.9.9,2001:db8::1,9.9.9.9,2001:0db8::1,8.8.8.8,::ffff:808:808")
	if err != nil || got != "9.9.9.9, 2001:db8::1, 8.8.8.8" {
		t.Fatalf("got %q: %v", got, err)
	}
}

func TestDNSPreservationAndPromotion(t *testing.T) {
	const raw = "[snell-server]\nlisten = 0.0.0.0:19201\npsk = Independent_test_key\n"
	const manual = "8.8.8.8,1.1.1.1"
	path := filepath.Join(t.TempDir(), "19201.conf")
	save := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save([]byte(raw + "dns = " + manual + "\n"))
	edit := func(next Config) []byte {
		t.Helper()
		data, err := encodeConfig(path, next)
		if err != nil {
			t.Fatal(err)
		}
		save(data)
		return data
	}
	if got := string(edit(Config{Mode: "unshaped"})); !strings.Contains(got, "dns = "+manual+"\n") {
		t.Fatal("unrelated edit lost manual DNS")
	}
	own := edit(Config{DNSServers: "9.9.9.9"})
	if got, err := promoteConfig(own, manual, "9.9.9.9"); err != nil || string(got) != string(own) {
		t.Fatal("replaced listener-specific DNS", err)
	}
	if got, err := promoteConfig([]byte(raw), manual, ""); err != nil || string(got) != raw+"dns = 8.8.8.8, 1.1.1.1\n" {
		t.Fatal("missing legacy inheritance", err)
	}
	edit(Config{DNSServers: " none "})
	cleared := edit(Config{Mode: "default"})
	if got, err := promoteConfig(cleared, manual, ""); err != nil || usesSystemDNS(got) || strings.Contains(string(got), "dns =") {
		t.Fatal("promotion reversed explicit opt-out", err)
	}
}
