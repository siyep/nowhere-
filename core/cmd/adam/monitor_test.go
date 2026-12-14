package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMonitorAndExport(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ADAM_ROOT_PREFIX", root)
	t.Setenv("SVC_INIT_OVERRIDE", "none")
	dir := filepath.Join(root, "etc/adam-xray/nodes")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.env"), []byte(`N_TYPE="ss2022"
N_PORT="12345"
N_PASS="secretPSK"
N_UUID="secretUUID"
N_METHOD="2022-blake3-aes-128-gcm"
N_PRIVATE="secretKEY"
N_NAME="secretNAME"
`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"status", "doctor"} {
		var out bytes.Buffer
		var doc map[string]any
		if run([]string{"--non-interactive", cmd, "--json"}, &out, &out) != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc["schema_version"] != float64(1) || doc["services"] == nil || doc["certificates"] == nil || strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "://") {
			t.Fatal(cmd, out.String())
		}
	}
	for _, format := range []string{"mihomo", "surge", "singbox"} {
		var out bytes.Buffer
		if run([]string{"export", "--format", format, "--raw", "--override-addr", "edge.example.org:45001"}, &out, &out) != 0 || !strings.Contains(out.String(), "edge.example.org") || !strings.Contains(out.String(), "45001") || !strings.Contains(out.String(), "secretPSK") || strings.Contains(out.String(), "Generated") || strings.Contains(out.String(), "[Proxy]") || strings.Contains(out.String(), "proxies:") || format == "singbox" && !json.Valid(out.Bytes()) {
			t.Fatal(format, out.String())
		}
	}
}
