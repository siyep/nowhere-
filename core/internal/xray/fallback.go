package xray

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

// Fallback is a server-only destination. An empty Dest leaves existing rules untouched.
type Fallback struct {
	Dest string
	Xver int
}

func ValidFallback(dest string, listen int) bool {
	host, port, err := net.SplitHostPort(dest)
	if err != nil || !config.IsSafeHost(host) || net.JoinHostPort(host, port) != dest || parsePort(port) == 0 {
		return false
	}
	addr, _ := netip.ParseAddr(host)
	if addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	return parsePort(port) != listen || !(addr.IsLoopback() || strings.EqualFold(host, "localhost"))
}

func (f Fallback) validate(kind string, port int) error {
	if f == (Fallback{}) {
		return nil
	}
	if kind != "vision" {
		return fmt.Errorf("--fallback requires a REALITY Vision node")
	}
	if f.Xver < 0 || f.Xver > 2 {
		return fmt.Errorf("--fallback-xver must be 0, 1 or 2")
	}
	if f.Dest == "off" && f.Xver == 0 {
		return nil
	}
	if !ValidFallback(f.Dest, port) {
		return fmt.Errorf("--fallback requires host:port distinct from the local listener; use off without --fallback-xver to disable")
	}
	return nil
}

func (f Fallback) apply(settings object) {
	switch f.Dest {
	case "":
		return
	case "off":
		delete(settings, "fallbacks")
	default:
		settings["fallbacks"] = []object{{"dest": f.Dest, "xver": f.Xver}}
	}
}

func (f Fallback) edit(inbound object, values map[string]string) error {
	port := parsePort(values["N_PORT"])
	settings, _ := inbound["settings"].(object)
	if f == (Fallback{}) {
		// A port-only edit must not turn an existing loopback destination into a loop.
		rules, _ := settings["fallbacks"].([]any)
		for _, rule := range rules {
			item, _ := rule.(object)
			dest, _ := item["dest"].(string)
			if ValidFallback(dest, 0) && !ValidFallback(dest, port) {
				return fmt.Errorf("listener conflicts with local fallback destination")
			}
		}
		return nil
	}
	if err := f.validate(values["N_TYPE"], port); err != nil {
		return err
	}
	stream, _ := inbound["streamSettings"].(object)
	if values["N_ROUTE"] != "" || inbound["protocol"] != "vless" || settings["decryption"] != "none" || (stream["network"] != "tcp" && stream["network"] != "raw") || stream["security"] != "reality" {
		return fmt.Errorf("fallback requires a RAW VLESS REALITY inbound without VLESS Encryption")
	}
	f.apply(settings)
	return nil
}
