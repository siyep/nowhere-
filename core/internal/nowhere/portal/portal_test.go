package portal

import (
	"strings"
	"testing"
)

func TestPrepareDefaultsAndExplicitMorphQuery(t *testing.T) {
	cfg := map[string]string{
		"PUBLIC_HOST_VALUE": "portal.example.invalid",
		"PORT_VALUE":        "18443",
		"NET_VALUE":         "mix",
		"TLS_MODE_VALUE":    "1",
		"SHARED_KEY_VALUE":  "0123456789abcdef0123456789abcdef",
	}
	if err := Prepare(cfg); err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if cfg["MORPH_VALUE"] != "1" {
		t.Fatalf("expected MORPH_VALUE=1, got %q", cfg["MORPH_VALUE"])
	}
	if cfg["MORPH_GRADE_VALUE"] != "core" {
		t.Fatalf("expected default MORPH_GRADE_VALUE=core, got %q", cfg["MORPH_GRADE_VALUE"])
	}
	if cfg["MORPH_CIPHER_VALUE"] != "aes" {
		t.Fatalf("expected default MORPH_CIPHER_VALUE=aes, got %q", cfg["MORPH_CIPHER_VALUE"])
	}
	if got := MorphQuery(map[string]string{"MORPH_VALUE": "1"}); got != "morph=1&grade=core&cipher=aes" {
		t.Fatalf("MorphQuery defaults = %q, want morph=1&grade=core&cipher=aes", got)
	}
	if got := MorphQuery(map[string]string{"MORPH_VALUE": "1", "MORPH_GRADE_VALUE": "full", "MORPH_CIPHER_VALUE": "chacha"}); got != "morph=1&grade=full&cipher=chacha" {
		t.Fatalf("MorphQuery full/chacha = %q, want morph=1&grade=full&cipher=chacha", got)
	}
	if got := MorphQuery(map[string]string{"MORPH_VALUE": "0", "MORPH_GRADE_VALUE": "full", "MORPH_CIPHER_VALUE": "chacha"}); got != "morph=0" {
		t.Fatalf("MorphQuery disabled = %q, want morph=0", got)
	}

	u, _, err := BuildURL(cfg)
	if err != nil {
		t.Fatalf("BuildURL failed: %v", err)
	}
	if !strings.Contains(u, "tls=1&morph=1&grade=core&cipher=aes") {
		t.Fatalf("BuildURL must explicitly include morph/grade/cipher, got %q", u)
	}
}

func TestShareMorphQueryCompact(t *testing.T) {
	cases := []struct {
		morph, grade, cipher, want string
	}{
		{"1", "", "", ""},
		{"1", "core", "aes", ""},
		{"1", "full", "aes", "grade=full"},
		{"1", "core", "chacha", "cipher=chacha"},
		{"1", "full", "chacha", "grade=full&cipher=chacha"},
		{"0", "core", "aes", "morph=0"},
	}
	for _, tc := range cases {
		got := ShareMorphQuery(map[string]string{
			"MORPH_VALUE":        tc.morph,
			"MORPH_GRADE_VALUE":  tc.grade,
			"MORPH_CIPHER_VALUE": tc.cipher,
		})
		if got != tc.want {
			t.Errorf("ShareMorphQuery(%q, %q, %q) = %q, want %q", tc.morph, tc.grade, tc.cipher, got, tc.want)
		}
	}
}
