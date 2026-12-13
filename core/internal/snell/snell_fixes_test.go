package snell

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCandidatesCoverageAndDeduplication(t *testing.T) {
	fromBeta := candidates("v6.0.0b4")
	for _, want := range []string{"v6.0.0b5", "v6.0.0rc", "v6.0.0rc1", "v6.0.0rc2", "v6.0.0", "v6.0.1b1", "v6.0.1rc", "v6.1.0b2", "v6.1.0rc1"} {
		if !slices.Contains(fromBeta, want) {
			t.Errorf("candidates(v6.0.0b4) missing %q", want)
		}
	}

	fromBareRC := candidates("v6.0.0rc")
	for _, want := range []string{"v6.0.0rc1", "v6.0.0rc2", "v6.0.0", "v6.0.1b1", "v6.0.1rc1"} {
		if !slices.Contains(fromBareRC, want) {
			t.Errorf("candidates(v6.0.0rc) missing %q", want)
		}
	}

	fromRelease := candidates("v6.0.0")
	for _, want := range []string{"v6.0.1b1", "v6.0.1b2", "v6.0.1b3", "v6.0.1rc", "v6.0.1rc1", "v6.0.1", "v6.1.0b2", "v7.0.0"} {
		if !slices.Contains(fromRelease, want) {
			t.Errorf("candidates(v6.0.0) missing %q", want)
		}
	}

	seen := make(map[string]bool)
	for _, tag := range fromBeta {
		if seen[tag] {
			t.Errorf("duplicate candidate %q", tag)
		}
		seen[tag] = true
	}
}

func TestIsPrereleaseTagAndLatest(t *testing.T) {
	for _, pre := range []string{"v6.0.0b1", "v6.0.0rc", "v6.0.0rc1", "v6.0.0-beta.1", "v6.0.0RC2"} {
		if !isPrereleaseTag(pre) {
			t.Errorf("expected %q to be detected as prerelease", pre)
		}
	}
	if isPrereleaseTag("v6.0.0") {
		t.Errorf("expected v6.0.0 not to be prerelease")
	}
	tags := []string{"v6.0.0b1", "v6.0.0b4", "v6.0.0", "v6.0.1b1"}
	if got := latest(tags, 6, true); got != "v6.0.0" {
		t.Errorf("latest stable = %q, want v6.0.0", got)
	}
	if got := latest(tags, 6, false); got != "v6.0.1b1" {
		t.Errorf("latest beta = %q, want v6.0.1b1", got)
	}
}

func TestEncodeConfigUnsafeRawGuardrail(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "snell-server.conf")

	raw, err := encodeConfig(conf, Config{Port: 20000, Mode: "unsafe-raw", GeneratePSK: true})
	if err != nil {
		t.Fatalf("unexpected error for default unsafe-raw: %v", err)
	}
	if !strings.Contains(string(raw), "listen = 127.0.0.1:20000\n") {
		t.Fatalf("unsafe-raw should default to loopback listen, got:\n%s", raw)
	}

	if _, err := encodeConfig(conf, Config{Port: 20000, ListenHost: "wildcard", Mode: "unsafe-raw", GeneratePSK: true}); err == nil {
		t.Fatalf("expected error when binding unsafe-raw to wildcard without override")
	}

	if _, err := encodeConfig(conf, Config{Port: 20000, ListenHost: "10.0.0.5", Mode: "unsafe-raw", GeneratePSK: true}); err != nil {
		t.Fatalf("expected private IP listen to be allowed for unsafe-raw: %v", err)
	}

	if _, err := encodeConfig(conf, Config{Port: 20000, ListenHost: "wildcard", Mode: "unsafe-raw", AllowPublicUnsafeRaw: true, GeneratePSK: true}); err != nil {
		t.Fatalf("expected explicit override to allow wildcard unsafe-raw: %v", err)
	}
}

func TestEncodeConfigDNSAndEgressAndLegacyCleanup(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "snell-server.conf")
	initial := "[snell-server]\nlisten = 0.0.0.0:20000\npsk = AbCdEfGhIjKl1234567890\nobfs = http\nobfs-host = example.com\nipv6 = true\n"
	if err := os.WriteFile(conf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	legacy, err := LegacyKeysPresent(conf)
	if err != nil || len(legacy) != 3 {
		t.Fatalf("LegacyKeysPresent = %v, %v; want 3 keys", legacy, err)
	}

	updated, err := encodeConfig(conf, Config{
		DNSServers:      "1.1.1.1, 2606:4700:4700::1111",
		EgressInterface: "eth0",
	})
	if err != nil {
		t.Fatalf("encodeConfig failed: %v", err)
	}
	text := string(updated)
	for _, forbidden := range []string{"obfs =", "obfs-host =", "ipv6 ="} {
		if strings.Contains(text, forbidden) {
			t.Errorf("legacy key %q was not stripped:\n%s", forbidden, text)
		}
	}
	if !strings.Contains(text, "dns = 1.1.1.1, 2606:4700:4700::1111\n") {
		t.Errorf("missing normalized dns field:\n%s", text)
	}
	if !strings.Contains(text, "egress-interface = eth0\n") {
		t.Errorf("missing egress-interface field:\n%s", text)
	}

	if err := os.WriteFile(conf, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	cleared, err := encodeConfig(conf, Config{DNSServers: "-", EgressInterface: "-"})
	if err != nil {
		t.Fatalf("clearing dns/egress failed: %v", err)
	}
	if strings.Contains(string(cleared), "dns =") || strings.Contains(string(cleared), "egress-interface =") {
		t.Errorf("expected dns and egress-interface to be removed:\n%s", cleared)
	}
}

func TestValidNodeName(t *testing.T) {
	for _, ok := range []string{"", "Snell-v6", "香港 节点 01", "HK_Node (v6)"} {
		if !ValidNodeName(ok) {
			t.Errorf("expected %q to be valid node name", ok)
		}
	}
	for _, bad := range []string{"   ", "a=b", "a,b", "a#b", "a;b", "[node]", "line1\nline2"} {
		if ValidNodeName(bad) {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestListenAddressClassifiers(t *testing.T) {
	if !IsWildcardListen("0.0.0.0:20000,[::]:20000") {
		t.Errorf("expected dual-stack wildcard to be wildcard")
	}
	if IsWildcardListen("127.0.0.1:20000") {
		t.Errorf("expected loopback not to be wildcard")
	}
	for _, priv := range []string{"127.0.0.1:20000", "[::1]:20000", "10.0.0.1:20000", "192.168.1.2:20000", "100.64.0.2:20000"} {
		if !IsLoopbackOrPrivateListen(priv) {
			t.Errorf("expected %q to be loopback/private", priv)
		}
	}
	for _, pub := range []string{"0.0.0.0:20000", "203.0.113.10:20000", "127.0.0.1:20000,[::]:20000"} {
		if IsLoopbackOrPrivateListen(pub) {
			t.Errorf("expected %q not to be loopback/private", pub)
		}
	}
}

func TestParseProcNetTCPListen(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "tcp")
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345\n" +
		"   1: 0100007F:4E21 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12346\n"
	if err := os.WriteFile(sample, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := procNetTCPHasListen(sample, 20000); err != nil || !ok {
		t.Fatalf("port 20000 (0x4E20, st=0A) should be detected listening: ok=%v err=%v", ok, err)
	}
	if ok, err := procNetTCPHasListen(sample, 20001); err != nil || ok {
		t.Fatalf("port 20001 (0x4E21, st=01 ESTABLISHED) should not be detected listening: ok=%v err=%v", ok, err)
	}
}

func TestValidateSettingsNewKeys(t *testing.T) {
	if err := validateSettings(map[string]string{
		"SNELL_AUTO_UPDATE_POLICY": "notify-only",
		"SNELL_LOG_LEVEL":          "verbose",
		"SNELL_REUSE":              "false",
		"SNELL_TFO":                "true",
	}); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	if err := validateSettings(map[string]string{"SNELL_AUTO_UPDATE_POLICY": "invalid"}); err == nil {
		t.Fatalf("expected invalid policy to fail")
	}
	if err := validateSettings(map[string]string{"SNELL_LOG_LEVEL": "debug"}); err == nil {
		t.Fatalf("expected invalid log level to fail")
	}
}

func TestParseSSListenFamilies(t *testing.T) {
	sample := strings.Join([]string{
		"LISTEN 0 50 0.0.0.0:20000 0.0.0.0:*",
		"LISTEN 0 50 [::]:20000 [::]:*",
		"LISTEN 0 50 127.0.0.1:20001 0.0.0.0:*",
		"LISTEN 0 50 [::1]:20002 [::]:*",
		"LISTEN 0 50 *:20003 *:*",
	}, "\n")
	if v4, v6 := parseSSListenFamilies(sample, 20000); !v4 || !v6 {
		t.Errorf("port 20000 want dual-stack, got v4=%v v6=%v", v4, v6)
	}
	if v4, v6 := parseSSListenFamilies(sample, 20001); !v4 || v6 {
		t.Errorf("port 20001 want v4 only, got v4=%v v6=%v", v4, v6)
	}
	if v4, v6 := parseSSListenFamilies(sample, 20002); v4 || !v6 {
		t.Errorf("port 20002 want v6 only, got v4=%v v6=%v", v4, v6)
	}
	if v4, v6 := parseSSListenFamilies(sample, 20003); !v4 || !v6 {
		t.Errorf("port 20003 wildcard want both families, got v4=%v v6=%v", v4, v6)
	}
}

func TestUnitSpecEgressCapabilities(t *testing.T) {
	plain := unitSpec("snell", "/etc/snell/snell-server.conf", "info", false)
	if !plain.NetBindCap || plain.NetRawCap || plain.NetAdminCap {
		t.Fatalf("plain unitSpec caps unexpected: %+v", plain)
	}
	withEgress := unitSpec("snell", "/etc/snell/snell-server.conf", "verbose", true)
	if !withEgress.NetBindCap || !withEgress.NetRawCap || !withEgress.NetAdminCap || !strings.Contains(withEgress.ExecStart, " -l verbose ") {
		t.Fatalf("egress unitSpec unexpected: %+v", withEgress)
	}
}
