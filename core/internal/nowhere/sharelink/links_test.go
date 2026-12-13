package sharelink

import (
	"errors"
	"strings"
	"testing"

	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

func TestRenderExplicitShareLinksAndServiceURLs(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	host := "portal.example.invalid"
	cfg := map[string]string{
		"PUBLIC_HOST_VALUE":     host,
		"DOMAIN_VALUE":          host,
		"PORT_VALUE":            "19666",
		"NET_VALUE":             "mix",
		"TLS_MODE_VALUE":        "2",
		"CRT_RUNTIME_VALUE":     "/etc/nowhere/certs/active/fullchain.pem",
		"KEY_PEM_RUNTIME_VALUE": "/etc/nowhere/certs/active/privkey.pem",
		"SHARED_KEY_VALUE":      key,
		"MORPH_VALUE":           "1",
		"MORPH_GRADE_VALUE":     "core",
		"MORPH_CIPHER_VALUE":    "aes",
		"OUT_TYPE_VALUE":        "egress",
	}
	if err := portal.Prepare(cfg); err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	links, err := Render(cfg, host, "")
	if err != nil {
		t.Fatalf("Render tls=2 failed: %v", err)
	}
	// Share links must always emit explicit morph/grade/cipher to prevent client default drift.
	wantTCP := "nowhere://" + key + "@" + host + ":19666?net=tcp&morph=1&grade=core&cipher=aes#Nowhere-" + host
	if links.TCP != wantTCP {
		t.Fatalf("TCP share link = %q, want %q", links.TCP, wantTCP)
	}
	wantUDP := "nowhere://" + key + "@" + host + ":19666?net=udp&morph=1&grade=core&cipher=aes#Nowhere-" + host
	if links.UDP != wantUDP {
		t.Fatalf("UDP share link = %q, want %q", links.UDP, wantUDP)
	}
	// Service URLs carry the same explicit morph/grade/cipher.
	if !strings.Contains(links.Vector, "morph=1&grade=core&cipher=aes") {
		t.Fatalf("Vector URL must include explicit morph params, got %q", links.Vector)
	}
	if !strings.Contains(links.Egress, "morph=1&grade=core&cipher=aes") {
		t.Fatalf("Egress URL must include explicit morph params, got %q", links.Egress)
	}

	// Explicit grade=full & cipher=chacha appear in share link.
	cfgFull := map[string]string{
		"PUBLIC_HOST_VALUE":     host,
		"DOMAIN_VALUE":          host,
		"PORT_VALUE":            "19666",
		"NET_VALUE":             "tcp",
		"TLS_MODE_VALUE":        "2",
		"CRT_RUNTIME_VALUE":     "/etc/nowhere/certs/active/fullchain.pem",
		"KEY_PEM_RUNTIME_VALUE": "/etc/nowhere/certs/active/privkey.pem",
		"SHARED_KEY_VALUE":      key,
		"MORPH_VALUE":           "1",
		"MORPH_GRADE_VALUE":     "full",
		"MORPH_CIPHER_VALUE":    "chacha",
	}
	if err := portal.Prepare(cfgFull); err != nil {
		t.Fatalf("Prepare full failed: %v", err)
	}
	linksFull, err := Render(cfgFull, host, "")
	if err != nil {
		t.Fatalf("Render full/chacha failed: %v", err)
	}
	if !strings.Contains(linksFull.TCP, "?net=tcp&morph=1&grade=full&cipher=chacha#Nowhere-"+host) {
		t.Fatalf("full/chacha TCP share link = %q, want ?net=tcp&morph=1&grade=full&cipher=chacha", linksFull.TCP)
	}

	// Morph disabled emits morph=0 explicitly.
	cfgOff := map[string]string{
		"PUBLIC_HOST_VALUE":     host,
		"DOMAIN_VALUE":          host,
		"PORT_VALUE":            "19666",
		"NET_VALUE":             "tcp",
		"TLS_MODE_VALUE":        "2",
		"CRT_RUNTIME_VALUE":     "/etc/nowhere/certs/active/fullchain.pem",
		"KEY_PEM_RUNTIME_VALUE": "/etc/nowhere/certs/active/privkey.pem",
		"SHARED_KEY_VALUE":      key,
		"MORPH_VALUE":           "0",
	}
	if err := portal.Prepare(cfgOff); err != nil {
		t.Fatalf("Prepare morph=0 failed: %v", err)
	}
	linksOff, err := Render(cfgOff, host, "")
	if err != nil {
		t.Fatalf("Render morph=0 failed: %v", err)
	}
	if !strings.Contains(linksOff.TCP, "?net=tcp&morph=0#Nowhere-"+host) {
		t.Fatalf("morph=0 TCP share link = %q, want ?net=tcp&morph=0", linksOff.TCP)
	}
}

func TestRenderMissingPinGracefulDegradation(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	host := "portal.example.invalid"
	cfg := map[string]string{
		"PUBLIC_HOST_VALUE": host,
		"PORT_VALUE":        "19666",
		"NET_VALUE":         "mix",
		"TLS_MODE_VALUE":    "1",
		"SHARED_KEY_VALUE":  key,
		"OUT_TYPE_VALUE":    "egress",
	}
	if err := portal.Prepare(cfg); err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	links, err := Render(cfg, host, "")
	if !errors.Is(err, ErrMissingPin) {
		t.Fatalf("expected ErrMissingPin, got %v", err)
	}
	if links.TCP == "" || links.UDP == "" || links.ImportTCP == "" || links.ImportUDP == "" {
		t.Fatalf("expected share links to still be populated on ErrMissingPin, got %+v", links)
	}
	if links.Egress != "" {
		t.Fatalf("expected Egress URL to be omitted without pin, got %q", links.Egress)
	}
	// ProbeURL must still fail without pin for tls=1.
	if _, err := ProbeURL(cfg, host, "", false); !errors.Is(err, ErrMissingPin) {
		t.Fatalf("ProbeURL should fail with ErrMissingPin when pin is absent, got %v", err)
	}
}
