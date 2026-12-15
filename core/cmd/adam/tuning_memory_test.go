package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMemoryCLIRejectsUnsafeArguments(t *testing.T) {
	t.Setenv("ADAM_ROOT_PREFIX", t.TempDir())
	for _, args := range []string{"apply --swap-mb -1", "status --force", "apply --force", "remove --json", "_zram-up", "resize --swap-mb 512", "apply --zram-pct 101 --dry-run --json"} {
		var out bytes.Buffer
		c := tuningCLI{out: &out}
		if e := c.memory(t.Context(), strings.Fields(args)); e == nil || strings.Contains(out.String(), `"schema_version":0`) {
			t.Fatal(args, e, out.String())
		}
	}
}
