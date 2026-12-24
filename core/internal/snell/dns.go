package snell

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
)

// InstallDNS applies only when creating the primary configuration. Do not
// bypass a working resolver (including private DNS) on ordinary installs.
func InstallDNS() string {
	raw, _ := os.ReadFile("/etc/resolv.conf")
	return stubDNS(string(raw))
}

func stubDNS(resolv string) string {
	for line := range strings.SplitSeq(resolv, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() {
			return "8.8.8.8, 1.1.1.1"
		}
		break
	}
	return ""
}

func clearDNS(raw string) bool {
	raw = strings.TrimSpace(raw)
	return raw == "-" || strings.EqualFold(raw, "none")
}

// Older extra listeners had no dns field even when the primary did.
// Distinguish an explicit opt-out from that omission during promotion.
const systemDNS = "# adam: use system resolver"

func usesSystemDNS(raw []byte) bool {
	for line := range bytes.Lines(raw) {
		if string(bytes.TrimSpace(line)) == systemDNS {
			return true
		}
	}
	return false
}

func promoteConfig(raw []byte, primary, extra string) ([]byte, error) {
	if usesSystemDNS(raw) {
		// The opt-out marker only applies to secondary listeners.
		var buf bytes.Buffer
		for line := range bytes.Lines(raw) {
			if string(bytes.TrimSpace(line)) != systemDNS {
				buf.Write(line)
			}
		}
		return buf.Bytes(), nil
	}
	if extra != "" || primary == "" {
		return raw, nil
	}
	dns, err := normalizeDNSServers(primary)
	if err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(raw, "\r\n"), "\ndns = "+dns+"\n"...), nil
}
