package egress

import "testing"

func TestParseDefaultsAndFirstDuplicateWins(t *testing.T) {
	c, err := Parse("egress://0123456789abcdef0123456789abcdef@portal.example.invalid/udp:19667")
	if err != nil {
		t.Fatalf("Parse default URL failed: %v", err)
	}
	if !c.Morph || c.Grade != "core" || c.Cipher != "aes" {
		t.Fatalf("unexpected v3.6.0+ defaults: morph=%v grade=%q cipher=%q", c.Morph, c.Grade, c.Cipher)
	}

	// Upstream v3.6.0: first recognized duplicate query param wins.
	dup, err := Parse("egress://0123456789abcdef0123456789abcdef@portal.example.invalid/tcp:19666?morph=1&grade=core&grade=full&cipher=aes&cipher=chacha")
	if err != nil {
		t.Fatalf("Parse duplicate params failed: %v", err)
	}
	if dup.Grade != "core" || dup.Cipher != "aes" {
		t.Fatalf("expected first duplicate to win, got grade=%q cipher=%q", dup.Grade, dup.Cipher)
	}

	dup2, err := Parse("egress://0123456789abcdef0123456789abcdef@portal.example.invalid/tcp:19666?morph=1&grade=full&grade=core&cipher=chacha&cipher=aes")
	if err != nil {
		t.Fatalf("Parse duplicate params 2 failed: %v", err)
	}
	if dup2.Grade != "full" || dup2.Cipher != "chacha" {
		t.Fatalf("expected first duplicate to win, got grade=%q cipher=%q", dup2.Grade, dup2.Cipher)
	}

	disabled, err := Parse("egress://0123456789abcdef0123456789abcdef@portal.example.invalid/tcp:19666?morph=0")
	if err != nil {
		t.Fatalf("Parse morph=0 failed: %v", err)
	}
	if disabled.Morph {
		t.Fatalf("expected morph=false when morph=0")
	}

	if _, err := Parse("egress://0123456789abcdef0123456789abcdef@portal.example.invalid/tcp:19666?grade=bogus"); err == nil {
		t.Fatalf("expected invalid grade to fail")
	}
}
