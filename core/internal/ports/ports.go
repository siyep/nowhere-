package ports

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Reservation represents one managed TCP or UDP port ownership entry.
type Reservation struct {
	Service   string `json:"service"`
	Port      int    `json:"port"`
	Proto     string `json:"proto"` // tcp | udp
	LocalOnly bool   `json:"local_only,omitempty"`
}

func (r Reservation) Spec() string {
	return fmt.Sprintf("%d/%s", r.Port, r.Proto)
}

// Registry is the unified port reservation truth table.
type Registry struct {
	Entries []Reservation
}

// Paths locates service config files for building the unified registry.
type Paths struct {
	NowhereEnv   string
	NowhereRole  string
	NowhereUnit  string
	SnellConf    string
	SnellPortDir string
	XrayNodes    string
	XrayForwards string
	RealmRules   string
	CaddySites   string
	ACMERenewal  string
	SSHPorts     []int
}

// Collect reads reservations from the manager's persisted configuration.
func Collect(p Paths) Registry {
	return collect(p, false)
}

// CollectListeners excludes certificate challenge ports that are only reserved temporarily.
func CollectListeners(p Paths) Registry {
	return collect(p, true)
}

func collect(p Paths, listenerOnly bool) Registry {
	type reservationKey struct {
		service string
		port    int
		proto   string
	}
	seen := make(map[reservationKey]int)
	var list []Reservation
	addEntry := func(svc string, port int, proto string, localOnly bool) {
		if port < 1 || port > 65535 {
			return
		}
		key := reservationKey{svc, port, proto}
		if idx, exists := seen[key]; exists {
			if !localOnly {
				list[idx].LocalOnly = false
			}
			return
		}
		seen[key] = len(list)
		list = append(list, Reservation{Service: svc, Port: port, Proto: proto, LocalOnly: localOnly})
	}
	add := func(svc string, port int, proto string) {
		addEntry(svc, port, proto, false)
	}
	sshPorts := p.SSHPorts
	if len(sshPorts) == 0 {
		sshPorts = []int{22}
	}
	for _, sp := range sshPorts {
		add("ssh", sp, "tcp")
	}
	collectNowhere(p, add, listenerOnly)
	for _, listener := range snellListenerDetails(p) {
		addEntry("snell", listener.port, "tcp", listener.localOnly)
	}
	if listenerOnly {
		p.ACMERenewal = ""
	}
	collectXray(p, add)
	collectForwardRules(p.RealmRules, "realm", "RULE_", add)
	collectCaddy(p.CaddySites, add)

	sort.Slice(list, func(i, j int) bool {
		if list[i].Service != list[j].Service {
			return list[i].Service < list[j].Service
		}
		if list[i].Port != list[j].Port {
			return list[i].Port < list[j].Port
		}
		return list[i].Proto < list[j].Proto
	})
	return Registry{Entries: list}
}

// SnellPorts identifies the primary listener and instantiated systemd listeners.
func SnellPorts(p Paths) (int, []int) {
	main := parseSnellListenPort(p.SnellConf)
	var extra []int
	for _, entry := range configFiles(p.SnellPortDir, ".conf") {
		port := portNumber(strings.TrimSuffix(filepath.Base(entry), ".conf"))
		if port == 0 {
			port = parseSnellListenPort(entry)
		}
		if port != 0 {
			extra = append(extra, port)
		}
	}
	return main, extra
}

type snellListener struct {
	port      int
	localOnly bool
}

var snellCGNAT = netip.MustParsePrefix("100.64.0.0/10")

func snellListenerDetails(p Paths) []snellListener {
	var out []snellListener
	if raw := readSnellListen(p.SnellConf); raw != "" {
		if port := parseListenPort(raw); port != 0 {
			out = append(out, snellListener{port: port, localOnly: isLocalOnlyListen(raw)})
		}
	}
	for _, entry := range configFiles(p.SnellPortDir, ".conf") {
		raw := readSnellListen(entry)
		port := portNumber(strings.TrimSuffix(filepath.Base(entry), ".conf"))
		if port == 0 {
			port = parseListenPort(raw)
		}
		if port != 0 {
			out = append(out, snellListener{port: port, localOnly: isLocalOnlyListen(raw)})
		}
	}
	return out
}

func parseSnellListenPort(path string) int {
	return parseListenPort(readSnellListen(path))
}

func readSnellListen(path string) string {
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "listen" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func parseListenPort(value string) int {
	first, _, _ := strings.Cut(value, ",")
	idx := strings.LastIndexByte(first, ':')
	if idx < 0 {
		return 0
	}
	if p, err := strconv.Atoi(strings.TrimSpace(first[idx+1:])); err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return 0
}

func isLocalOnlyListen(raw string) bool {
	found := false
	for part := range strings.SplitSeq(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		found = true
		idx := strings.LastIndexByte(entry, ':')
		if idx < 0 {
			return false
		}
		host := strings.Trim(strings.TrimSpace(entry[:idx]), "[]")
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !snellCGNAT.Contains(addr) {
			return false
		}
	}
	return found
}

// CheckConflict checks if port/proto is owned by any service other than excludeService.
func (r Registry) CheckConflict(port int, proto, excludeService string) (string, bool) {
	for _, e := range r.Entries {
		if e.Service == excludeService {
			continue
		}
		if e.Port == port && e.Proto == proto {
			return e.Service, true
		}
	}
	return "", false
}

// ConfirmOccupied grants an interactive, per-listener exception to the live socket check.
// Duplicate rules, inactive reservations and daemon activation retain their own validation.
type ConfirmOccupied func(port int, protocol string) error

func (confirm ConfirmOccupied) Check(port int, protocol string) error {
	if confirm == nil {
		return fmt.Errorf("port %d/%s is already listening", port, protocol)
	}
	return confirm(port, protocol)
}

// BuildSyncCommands returns ordered firewall commands for ufw or firewalld, always placing SSH ports FIRST.
func (r Registry) BuildSyncCommands(backend string) ([][]string, error) {
	var sshSpecs, otherSpecs []string
	seenSpec := make(map[string]bool)
	for _, e := range r.Entries {
		if e.Service == "ssh" && e.Proto == "tcp" && !seenSpec[e.Spec()] {
			sshSpecs = append(sshSpecs, e.Spec())
			seenSpec[e.Spec()] = true
		}
	}
	if len(sshSpecs) == 0 {
		return nil, fmt.Errorf("no SSH ports registered; aborting firewall sync to prevent lockout")
	}
	for _, e := range r.Entries {
		if e.Service != "ssh" && !e.LocalOnly && !seenSpec[e.Spec()] {
			otherSpecs = append(otherSpecs, e.Spec())
			seenSpec[e.Spec()] = true
		}
	}
	specs := append(sshSpecs, otherSpecs...)
	var cmds [][]string
	switch backend {
	case "ufw":
		for _, sp := range specs {
			cmds = append(cmds, []string{"ufw", "allow", sp})
		}
	case "firewalld":
		for _, sp := range specs {
			cmds = append(cmds, []string{"firewall-cmd", "--permanent", "--add-port=" + sp})
		}
		cmds = append(cmds, []string{"firewall-cmd", "--reload"})
	default:
		return nil, fmt.Errorf("firewall synchronization requires UFW or firewalld")
	}
	return cmds, nil
}

// SnellBindings uses configured addresses, never a port inferred from a filename.
func SnellBindings(p Paths) []netip.AddrPort {
	var bindings []netip.AddrPort
	for _, path := range append(configFiles(p.SnellPortDir, ".conf"), p.SnellConf) {
		for item := range strings.SplitSeq(readSnellListen(path), ",") {
			item = strings.TrimSpace(item)
			a, err := netip.ParseAddrPort(item)
			if err != nil {
				// Legacy Snell configurations may omit IPv6 brackets.
				i := strings.LastIndexByte(item, ':')
				if i <= 0 {
					continue
				}
				ip, err := netip.ParseAddr(item[:i])
				if err != nil || !ip.Is6() {
					continue
				}
				a = netip.AddrPortFrom(ip, uint16(portNumber(item[i+1:])))
			}
			if a.Port() != 0 {
				bindings = append(bindings, a)
			}
		}
	}
	return bindings
}
