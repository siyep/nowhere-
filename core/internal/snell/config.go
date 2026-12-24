package snell

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Config struct {
	Port                 int
	ListenHost           string
	PSK                  string
	Mode                 string
	DNS                  string // dns-ip-preference
	DNSServers           string // dns (comma-separated upstream IPs; "-" or "none" clears)
	EgressInterface      string // egress-interface ("-" or "none" clears)
	GeneratePSK          bool
	AllowPublicUnsafeRaw bool
}

var pskPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{12,255}$`)
var iniKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var legacyConfigKeys = []string{"obfs", "obfs-host", "ipv6"}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func ReadConfig(path string) (Config, error) {
	values, err := config.ReadINI(path)
	if err != nil {
		return Config{}, err
	}
	port, hosts, err := parseListen(values["listen"])
	if err != nil {
		return Config{}, err
	}
	listenHost := ""
	if !IsWildcardListen(values["listen"]) {
		listenHost = strings.Join(hosts, ",")
	}
	return Config{
		Port:            port,
		ListenHost:      listenHost,
		PSK:             values["psk"],
		Mode:            defaultValue(values["mode"], "default"),
		DNS:             defaultValue(values["dns-ip-preference"], "default"),
		DNSServers:      values["dns"],
		EgressInterface: values["egress-interface"],
	}, nil
}

func ReadRawListen(path string) (string, error) {
	values, err := config.ReadINI(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(values["listen"]), nil
}

func LegacyKeysPresent(path string) ([]string, error) {
	values, err := config.ReadINI(path)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, key := range legacyConfigKeys {
		if _, ok := values[key]; ok {
			found = append(found, key)
		}
	}
	return found, nil
}

func parseListen(raw string) (int, []string, error) {
	entries := ListenAddresses(raw)
	if len(entries) == 0 {
		return 0, nil, fmt.Errorf("invalid Snell listen port")
	}
	var primary int
	var hosts []string
	for idx, entry := range entries {
		i := strings.LastIndexByte(entry, ':')
		if i < 0 {
			return 0, nil, fmt.Errorf("invalid Snell listen port")
		}
		p, err := strconv.Atoi(strings.TrimSpace(entry[i+1:]))
		if err != nil || p < 1 || p > 65535 {
			return 0, nil, fmt.Errorf("invalid Snell listen port")
		}
		if idx == 0 {
			primary = p
		}
		host := strings.TrimSpace(entry[:i])
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		hosts = append(hosts, host)
	}
	if primary < 1 || primary > 65535 {
		return 0, nil, fmt.Errorf("invalid Snell listen port")
	}
	return primary, hosts, nil
}

func ListenAddresses(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func IsWildcardListen(raw string) bool {
	entries := ListenAddresses(raw)
	if len(entries) == 0 {
		return true
	}
	for _, entry := range entries {
		i := strings.LastIndexByte(entry, ':')
		if i < 0 {
			return false
		}
		host := strings.TrimSpace(entry[:i])
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		if host != "" && host != "0.0.0.0" && host != "::" {
			return false
		}
	}
	return true
}

func IsLoopbackOrPrivateListen(raw string) bool {
	entries := ListenAddresses(raw)
	if len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		i := strings.LastIndexByte(entry, ':')
		if i < 0 {
			return false
		}
		host := strings.TrimSpace(entry[:i])
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !cgnatPrefix.Contains(addr) {
			return false
		}
	}
	return true
}

func ValidListenHost(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "wildcard") {
		return true
	}
	for part := range strings.SplitSeq(trimmed, ",") {
		host := strings.TrimSpace(part)
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		if _, err := netip.ParseAddr(host); err != nil {
			return false
		}
	}
	return true
}

func ValidDNSServers(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || clearDNS(raw) {
		return true
	}
	_, err := normalizeDNSServers(raw)
	return err == nil
}

func normalizeDNSServers(raw string) (string, error) {
	var addrs []string
	seen := make(map[netip.Addr]bool)
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		addr, err := netip.ParseAddr(item)
		zone := addr.Zone()
		addr = addr.Unmap()
		if err != nil || zone != "" || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			return "", fmt.Errorf("invalid Snell DNS server %q", item)
		}
		if !seen[addr] {
			seen[addr] = true
			addrs = append(addrs, addr.String())
		}
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("Snell DNS servers cannot be empty")
	}
	return strings.Join(addrs, ", "), nil
}

func ValidEgressInterface(name string) bool {
	return ifacePattern.MatchString(strings.TrimSpace(name))
}

func ipv6ListenerEnabled() bool {
	all, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil || strings.TrimSpace(string(all)) != "0" {
		return false
	}
	if def, err := os.ReadFile("/proc/sys/net/ipv6/conf/default/disable_ipv6"); err == nil && strings.TrimSpace(string(def)) == "1" {
		return false
	}
	return true
}

func formatListenForHost(host string, port int) (string, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || strings.EqualFold(trimmed, "wildcard") {
		value := fmt.Sprintf("0.0.0.0:%d", port)
		if ipv6ListenerEnabled() {
			value += fmt.Sprintf(",[::]:%d", port)
		}
		return value, nil
	}
	var out []string
	for part := range strings.SplitSeq(trimmed, ",") {
		item := strings.TrimSpace(part)
		item = strings.TrimPrefix(strings.TrimSuffix(item, "]"), "[")
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return "", fmt.Errorf("invalid Snell listen address %q", part)
		}
		if addr.Is6() {
			out = append(out, fmt.Sprintf("[%s]:%d", addr.String(), port))
		} else {
			out = append(out, fmt.Sprintf("%s:%d", addr.String(), port))
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("invalid Snell listen address")
	}
	return strings.Join(out, ","), nil
}

func encodeConfig(path string, next Config) ([]byte, error) {
	next.DNSServers = strings.TrimSpace(next.DNSServers)
	fields, err := config.ReadINI(path)
	if os.IsNotExist(err) {
		fields = make(map[string]string)
		if path == mainConfig && next.DNSServers == "" {
			next.DNSServers = InstallDNS()
		}
	} else if err != nil {
		return nil, err
	} else if path != mainConfig && next.DNSServers == "" && fields["dns"] == "" {
		// Retain a per-port opt-out across unrelated edits and port moves.
		raw, err := readRegular(path)
		if err != nil {
			return nil, err
		}
		if usesSystemDNS(raw) {
			next.DNSServers = "-"
		}
	}
	for _, legacy := range legacyConfigKeys {
		delete(fields, legacy)
	}
	if next.Mode != "" {
		if !slices.Contains([]string{"default", "unshaped", "unsafe-raw"}, next.Mode) {
			return nil, fmt.Errorf("invalid Snell mode")
		}
		fields["mode"] = next.Mode
	}
	fields["mode"] = defaultValue(fields["mode"], "default")

	existingPort, existingHosts, existingErr := parseListen(fields["listen"])
	port := next.Port
	if port > 65535 {
		return nil, fmt.Errorf("invalid Snell port")
	}
	if port == 0 && existingErr == nil {
		port = existingPort
	}
	if next.ListenHost != "" {
		if port == 0 {
			return nil, fmt.Errorf("Snell listen port is required")
		}
		value, err := formatListenForHost(next.ListenHost, port)
		if err != nil {
			return nil, err
		}
		fields["listen"] = value
	} else if next.Port > 0 {
		hostSpec := ""
		if existingErr == nil && !IsWildcardListen(fields["listen"]) {
			hostSpec = strings.Join(existingHosts, ",")
		} else if fields["mode"] == "unsafe-raw" && !next.AllowPublicUnsafeRaw {
			hostSpec = "127.0.0.1"
		}
		value, err := formatListenForHost(hostSpec, next.Port)
		if err != nil {
			return nil, err
		}
		fields["listen"] = value
	} else if fields["mode"] == "unsafe-raw" && next.Mode == "unsafe-raw" && !next.AllowPublicUnsafeRaw && existingErr == nil && IsWildcardListen(fields["listen"]) {
		fields["listen"] = fmt.Sprintf("127.0.0.1:%d", existingPort)
	}
	if fields["listen"] == "" {
		return nil, fmt.Errorf("Snell listen port is required")
	}
	if fields["mode"] == "unsafe-raw" && !next.AllowPublicUnsafeRaw && !IsLoopbackOrPrivateListen(fields["listen"]) {
		return nil, fmt.Errorf("Snell unsafe-raw mode transmits plaintext and requires a loopback or private listen address")
	}
	psk := next.PSK
	if next.GeneratePSK || (psk == "" && fields["psk"] == "") {
		psk, err = NewPSK()
		if err != nil {
			return nil, err
		}
	}
	if psk != "" {
		if !ValidPSK(psk) {
			return nil, fmt.Errorf("Snell PSK must use 12–255 letters, digits, underscores or hyphens")
		}
		fields["psk"] = psk
	}
	if next.DNS != "" {
		if !slices.Contains([]string{"default", "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only"}, next.DNS) {
			return nil, fmt.Errorf("invalid Snell DNS preference")
		}
		fields["dns-ip-preference"] = next.DNS
	}
	fields["dns-ip-preference"] = defaultValue(fields["dns-ip-preference"], "default")
	if next.DNSServers != "" {
		if clearDNS(next.DNSServers) {
			delete(fields, "dns")
		} else {
			normalized, err := normalizeDNSServers(next.DNSServers)
			if err != nil {
				return nil, err
			}
			fields["dns"] = normalized
		}
	}
	if next.EgressInterface != "" {
		if next.EgressInterface == "-" || strings.EqualFold(next.EgressInterface, "none") {
			delete(fields, "egress-interface")
		} else {
			iface := strings.TrimSpace(next.EgressInterface)
			if !ValidEgressInterface(iface) {
				return nil, fmt.Errorf("invalid Snell egress-interface %q", next.EgressInterface)
			}
			fields["egress-interface"] = iface
		}
	}

	keys := make([]string, 0, len(fields))
	for key, value := range fields {
		if !iniKey.MatchString(key) || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("invalid Snell configuration field")
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var buf strings.Builder
	buf.WriteString("[snell-server]\n")
	if path != mainConfig && clearDNS(next.DNSServers) {
		buf.WriteString(systemDNS + "\n")
	}
	for _, key := range keys {
		fmt.Fprintf(&buf, "%s = %s\n", key, fields[key])
	}
	return []byte(buf.String()), nil
}

func ValidPSK(psk string) bool { return pskPattern.MatchString(psk) }

func NewPSK() (string, error) {
	const base = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	n, err := rand.Int(rand.Reader, big.NewInt(17))
	if err != nil {
		return "", err
	}
	out := make([]byte, 32+n.Int64())
	for i := range out {
		alphabet := base
		if i > 0 && i < len(out)-1 {
			alphabet += "_-"
		}
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[index.Int64()]
	}
	return string(out), nil
}

func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
