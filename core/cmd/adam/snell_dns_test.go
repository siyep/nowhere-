package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

func TestSnellDNSWizard(t *testing.T) {
	for lang, warning := range map[string]string{"en": "non-loopback", "zh": "非回环"} {
		for _, want := range []string{"", "-", "none", "9.9.9.9"} {
			var out bytes.Buffer
			in := strings.NewReader("127.0.0.53\n::\n224.0.0.1\nfe80::1%eth0\n" + want + "\n")
			g := guide{&out, prompt.New(in, &out), i18n.Localizer{Lang: lang}}
			got, err := g.snellDNS("8.8.8.8,1.1.1.1")
			if err != nil || got != want || !strings.Contains(out.String(), "8.8.8.8,1.1.1.1") || strings.Count(out.String(), warning) != 4 {
				t.Fatalf("%s: want %q, got %q (%v): %s", lang, want, got, err, out.String())
			}
		}
	}
}
