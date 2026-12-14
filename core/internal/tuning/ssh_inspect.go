package tuning

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/ports"
)

func SSHPort(p int) bool { return p == 22 || p >= 1024 && p <= 65535 }
func sshPorts(raw string) []int {
	var out []int
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "port" {
			if n, e := strconv.Atoi(f[1]); e == nil {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}
func listenerPorts(raw string, socket string) []int {
	var ps []int
	add := func(endpoint string) {
		_, port, e := net.SplitHostPort(endpoint)
		if e != nil {
			return
		}
		if p, e := strconv.Atoi(port); e == nil && p > 0 && !slices.Contains(ps, p) {
			ps = append(ps, p)
		}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && strings.Contains(line, "\"sshd\"") {
			add(f[3])
		}
	}
	for _, v := range strings.Fields(socket) {
		add(v)
	}
	slices.Sort(ps)
	return ps
}
func (s *sshTxn) listeners(ctx context.Context) []int {
	sock := ""
	if s.Socket.Active {
		sock, _ = s.output(ctx, "systemctl", "show", "--property=Listen", "--value", s.Socket.Name)
	}
	raw, _ := s.output(ctx, "ss", "-H", "-tlnp")
	return listenerPorts(raw, sock)
}
func addresses(raw string, port int) []string {
	var hosts []string
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "listenaddress" {
			continue
		}
		h, p, e := net.SplitHostPort(f[1])
		if e != nil || p != strconv.Itoa(port) {
			continue
		}
		ip := net.ParseIP(h)
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if ip.IsUnspecified() {
			if ip.To4() != nil {
				h = "127.0.0.1"
			} else {
				h = "::1"
			}
		}
		hosts = append(hosts, h)
	}
	return hosts
}
func (s *sshTxn) collectIncludes(path string, depth int) error {
	if depth > 16 {
		return errors.New("recursive sshd Include")
	}
	if e := s.snapshot(path); e != nil {
		return e
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		text, _, _ := strings.Cut(line, "#")
		words := strings.Fields(strings.ReplaceAll(text, "=", " "))
		if len(words) < 2 || !strings.EqualFold(words[0], "Include") {
			continue
		}
		for _, pat := range words[1:] {
			pat = strings.Trim(pat, "\"'")
			if !filepath.IsAbs(pat) {
				pat = filepath.Join("/etc/ssh", pat)
			}
			matches, e := filepath.Glob(pat)
			if e != nil {
				return e
			}
			for _, p := range matches {
				if e = s.collectIncludes(p, depth+1); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func commentPorts(data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) > 0 && strings.EqualFold(f[0], "Port") {
			lines[i] = "# Adam replaced: " + line
		}
	}
	return []byte(strings.Join(lines, "\n"))
}
func ShadowLocked(raw string) bool {
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.HasPrefix(line, "root:!") {
			return true
		}
	}
	return false
}
func AlpineLocked() bool {
	if _, e := os.Stat("/etc/alpine-release"); e != nil {
		return false
	}
	b, _ := os.ReadFile("/etc/shadow")
	return ShadowLocked(string(b))
}
func AuthorizedKeys(ctx context.Context) []SSHKey {
	raw, _ := os.ReadFile(sshAuth)
	var keys []SSHKey
	for line := range strings.SplitSeq(string(raw), "\n") {
		if k, e := ParseSSHKey(ctx, line); e == nil {
			keys = append(keys, k)
		}
	}
	return keys
}
func (m Manager) SSHStatus(ctx context.Context, tr func(string) string) string {
	s := sshTxn{m: m}
	err := s.detect(ctx)
	raw, _ := s.output(ctx, "sshd", "-T")
	ps, actual := sshPorts(raw), s.listeners(ctx)
	ufw, fw := ports.ActiveFirewallBackends(ctx)
	mode, _ := s.output(ctx, "getenforce")
	var b strings.Builder
	if s.rawFirewall(ctx) {
		fmt.Fprintln(&b, "nftables / iptables: DROP or REJECT")
	}
	fmt.Fprintf(&b, "%s %s active=%t enabled=%t %s active=%t enabled=%t\n", m.Control.Init, s.Service.Name, s.Service.Active, s.Service.Enabled, s.Socket.Name, s.Socket.Active, s.Socket.Enabled)
	fmt.Fprintf(&b, "ss: %v   sshd -T: %v   ufw=%t firewalld=%t SELinux=%s\n", actual, ps, ufw, fw, mode)
	if err != nil || len(actual) == 0 || !slices.Equal(ps, actual) {
		fmt.Fprintln(&b, tr("警告：实际监听与 SSH 配置不一致或无法确认。"))
	}
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "permitrootlogin", "permitemptypasswords", "authenticationmethods", "authorizedkeysfile", "strictmodes":
			fmt.Fprintln(&b, line)
		}
	}
	data, _ := os.ReadFile(sshAuth)
	for row := range strings.SplitSeq(string(data), "\n") {
		k, opts, e := parseLine(row)
		if e != nil {
			continue
		}
		if len(opts) > 0 {
			fmt.Fprint(&b, "[restricted] ")
		}
		f := strings.Fields(k.Line)
		fmt.Fprintln(&b, f[0], k.Fingerprint, strings.Join(f[2:], " "))
	}
	if bkp, e := os.ReadFile(sshPending); e == nil {
		fmt.Fprintln(&b, tr("SSH 备份目录"), string(bkp))
	}
	return b.String()
}
func checkListeners(raw string, want []int) error {
	expected := slices.Clone(want)
	slices.Sort(expected)
	if !slices.Equal(sshPorts(raw), expected) {
		return errors.New("conflicting Port directives or missing original SSH port")
	}
	for _, p := range want {
		if len(addresses(raw, p)) == 0 {
			return fmt.Errorf("no external ListenAddress on port %d", p)
		}
	}
	return nil
}
func (m Manager) LoginPort(dir string) int {
	s, e := loadSSH(m, dir)
	if e != nil {
		return 0
	}
	return s.ports(true)[0]
}

func firstInclude(raw []byte) bool {
	for line := range strings.SplitSeq(string(raw), "\n") {
		text, _, _ := strings.Cut(line, "#")
		f := strings.Fields(strings.ReplaceAll(text, "=", " "))
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 || !strings.EqualFold(f[0], "Include") {
			return false
		}
		p := strings.Trim(f[1], "\"'")
		return p == "sshd_config.d/*.conf" || p == "/etc/ssh/sshd_config.d/*.conf"
	}
	return false
}
func authConflict(raw []byte) bool {
	for line := range strings.SplitSeq(strings.ToLower(string(raw)), "\n") {
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication", "permitemptypasswords":
			if f[1] != "no" {
				return true
			}
		case "pubkeyauthentication":
			if f[1] != "yes" {
				return true
			}
		case "permitrootlogin":
			if f[1] != "prohibit-password" && f[1] != "without-password" {
				return true
			}
		}
	}
	return false
}
