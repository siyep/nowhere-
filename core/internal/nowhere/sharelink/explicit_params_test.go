package sharelink

import (
	"strings"
	"testing"
)

func TestShareLinksAlwaysIncludeExplicitNetAndMorph(t *testing.T) {
	const key = "1234567890abcdef1234567890abcdef"
	base := map[string]string{
		"SHARED_KEY_VALUE":      key,
		"DOMAIN_VALUE":          "portal.example.test",
		"PUBLIC_HOST_VALUE":     "portal.example.test",
		"PORT_VALUE":            "443",
		"NET_VALUE":             "mix",
		"TLS_MODE_VALUE":        "2",
		"CRT_RUNTIME_VALUE":     "/etc/nowhere/certs/active/fullchain.pem",
		"KEY_PEM_RUNTIME_VALUE": "/etc/nowhere/certs/active/privkey.pem",
		"MORPH_VALUE":           "1",
		"MORPH_GRADE_VALUE":     "core",
		"MORPH_CIPHER_VALUE":    "aes",
	}

	links, err := Render(base, "portal.example.test", "")
	if err != nil {
		t.Fatalf("Render(morph=1) failed: %v", err)
	}
	wantTCP := "nowhere://" + key + "@portal.example.test:443?net=tcp&morph=1&grade=core&cipher=aes#Nowhere-portal.example.test"
	wantUDP := "nowhere://" + key + "@portal.example.test:443?net=udp&morph=1&grade=core&cipher=aes#Nowhere-portal.example.test"
	if links.TCP != wantTCP {
		t.Errorf("TCP link = %q, want %q", links.TCP, wantTCP)
	}
	if links.UDP != wantUDP {
		t.Errorf("UDP link = %q, want %q", links.UDP, wantUDP)
	}

	base["MORPH_VALUE"] = "0"
	noMorph, err := Render(base, "portal.example.test", "")
	if err != nil {
		t.Fatalf("Render(morph=0) failed: %v", err)
	}
	if noMorph.TCP != "nowhere://"+key+"@portal.example.test:443?net=tcp&morph=0#Nowhere-portal.example.test" {
		t.Errorf("TCP morph=0 link = %q", noMorph.TCP)
	}
	if noMorph.UDP != "nowhere://"+key+"@portal.example.test:443?net=udp&morph=0#Nowhere-portal.example.test" {
		t.Errorf("UDP morph=0 link = %q", noMorph.UDP)
	}
	if strings.Contains(noMorph.TCP, "grade=") || strings.Contains(noMorph.TCP, "cipher=") ||
		strings.Contains(noMorph.UDP, "grade=") || strings.Contains(noMorph.UDP, "cipher=") {
		t.Errorf("morph=0 links must omit grade and cipher: tcp=%q udp=%q", noMorph.TCP, noMorph.UDP)
	}
}
