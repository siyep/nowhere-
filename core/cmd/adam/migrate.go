package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/corepin"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
)

// Use the kernel route selection without sending a packet, including on NAT hosts.
func localRoute(ip netip.Addr) (string, string) {
	dst := "192.0.2.1:9"
	if ip.Is6() {
		dst = "[2001:db8::1]:9"
	}
	conn, e := net.Dial("udp", dst)
	if e != nil {
		return "", ""
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).IP
	ifs, _ := net.Interfaces()
	for _, iface := range ifs {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			v, _, _ := net.ParseCIDR(a.String())
			if local.Equal(v) {
				return local.String(), iface.Name
			}
		}
	}
	return "", ""
}
func migrationIP(ip string) (netip.Addr, error) {
	addr, e := netip.ParseAddr(ip)
	addr = addr.Unmap()
	if e != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return netip.Addr{}, errors.New("invalid --new-ip: public address required")
	}
	return addr, nil
}
func migratedArchive(dir, work, ip string, network *ports.RestoreNetwork) (string, error) {
	addr, e := migrationIP(ip)
	if e != nil {
		return "", e
	}
	root := filepath.Join(dir, "state")
	if e = os.Mkdir(root, 0700); e != nil {
		return "", e
	}
	if e = backup.ExtractValidated(work, root); e != nil {
		return "", e
	}
	// A source SSH jail cannot describe SSH on the destination.
	if e := os.Remove(filepath.Join(root, "etc/fail2ban/jail.d/adam-sshd.local")); e != nil && !os.IsNotExist(e) {
		return "", e
	}
	local, iface := localRoute(addr)
	network.Interface = iface
	if e = rebind(root, addr.String(), local, iface); e != nil {
		return "", e
	}
	return backup.Create(root, dir, "")
}
func rebind(root, ip, local, iface string) error {
	old := map[string]bool{}
	for _, path := range []string{"etc/snell/adam-snell.env", "etc/adam-xray/adam-xray.env", "etc/nowhere/nowhere.env"} {
		p := filepath.Join(root, path)
		if st, e := os.Lstat(p); e == nil && st.Mode().IsRegular() {
			m, _ := config.ParseSafeEnvFile(p, nil)
			for _, k := range []string{"PUBLIC_HOST_VALUE", "XRAY_PUBLIC_HOST", "SNELL_PUBLIC_HOST"} {
				if net.ParseIP(m[k]) != nil {
					old[m[k]] = true
				}
			}
		}
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		switch strings.Split(rel, "/")[0] {
		case "etc":
		default:
			return nil
		}
		if strings.HasPrefix(rel, "etc/adam-xray/") && strings.HasSuffix(p, ".json") {
			return rewriteBindings(p, local, iface)
		}
		if strings.HasPrefix(rel, "etc/snell/") && strings.HasSuffix(p, ".conf") {
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			return rewriteLocalConfig(p, b, local, iface)
		}
		if strings.HasPrefix(rel, "etc/adam-realm/") && strings.HasSuffix(p, ".toml") {
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			return rewriteLocalConfig(p, b, local, iface)
		}
		if !strings.HasSuffix(p, ".env") || !regexp.MustCompile("^etc/(nowhere|snell|adam-realm|adam-xray)/").MatchString(rel) {
			return nil
		}
		m, e := config.ParseSafeEnvFile(p, nil)
		if e != nil {
			return e
		}
		changed := false
		for k, v := range m {
			next := v
			switch k {
			case "PUBLIC_HOST_VALUE", "XRAY_PUBLIC_HOST", "SNELL_PUBLIC_HOST":
				if net.ParseIP(v) != nil || v == "" {
					next = ip
				}
			case "N_UP_ADDR", "N_UPLOAD_HOST", "N_DOWN_ADDR":
				if old[v] {
					next = ip
				}
			case "RULE_LIP", "RULE_THROUGH", "FWD_LIP", "N_LISTEN", "N_LIP", "XRAY_LISTEN":
				if a, e := netip.ParseAddr(strings.Trim(v, "[]")); e == nil && a.IsGlobalUnicast() {
					next = local
				}
			case "RULE_IN_IF", "RULE_OUT_IF":
				if v != "" && v != "lo" {
					next = iface
				}
			}
			if next != v {
				if next == "" {
					return errors.New("cannot detect target route")
				}
				m[k] = next
				changed = true
			}
		}
		if !changed {
			return nil
		}
		data, e := config.RenderSafeEnv(m)
		if e != nil {
			return e
		}
		return os.WriteFile(p, data, 0600)
	})
}

// Backups contain configuration only. The installers select the destination architecture.
func provisionMissing(ctx context.Context, ctl service.Controller, exe string, names []string, network ports.RestoreNetwork) error {
	err := installMissing("/", names, func(name, tag string) error {
		var e error
		switch name {
		case "xray":
			_, e = xray.Install(ctx, ctl, xray.InstallOptions{Reinstall: true})
		case "realm":
			_, e = realm.Install(ctx, ctl, tag, true, nil)
		case "snell":
			_, e = snell.Install(ctx, ctl, tag, snell.Config{}, nil, snell.InstallUI{})
		case "nowhere":
			if nowhere.Role() == "" {
				return nil
			}
			if tag == "" {
				tag = TargetNWVersion
			}
			_, _, e = nowhere.Update(ctx, ctl, nowhere.InstallOptions{Adam: exe, Tag: tag, SyncPorts: true}, nil)
		}
		return e
	})
	if err != nil {
		return err
	}
	return network.Sync(ctx)
}

// Derive the install plan solely from configuration members. No executable
// path, release URL or source architecture is taken from the backup.
func installMissing(root string, names []string, install func(string, string) error) error {
	for _, name := range []string{"xray", "realm", "snell", "nowhere"} {
		p := corepin.Paths(name)
		present := false
		for _, s := range names {
			if strings.HasPrefix(strings.TrimLeft(s, "./"), strings.TrimPrefix(p.Dir, "/")+"/") {
				present = true
				break
			}
		}
		if !present {
			continue
		}
		if info, e := os.Lstat(filepath.Join(root, p.Bin)); e == nil {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				return fmt.Errorf("invalid local %s executable", name)
			}
			continue
		} else if !os.IsNotExist(e) {
			return e
		}
		b, _ := os.ReadFile(filepath.Join(root, p.Dir, "version.txt"))
		tag := strings.TrimSpace(string(b))
		e := install(name, tag)
		if e != nil {
			return fmt.Errorf("restore %s: %w", name, e)
		}
	}
	return nil
}

// Only local bind fields may change. Never rewrite upstream addresses, TLS
// names, REALITY destinations or private loopback/abstract listeners.
func bindAddress(v, local string) string {
	a, e := netip.ParseAddr(strings.Trim(v, "[]"))
	if e != nil || !a.IsGlobalUnicast() {
		return v
	}
	return local
}
func rewriteBindings(path, local, iface string) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	var doc map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e = d.Decode(&doc); e != nil {
		// Some private state files contain arrays rather than Xray configuration.
		if json.Valid(b) {
			return nil
		}
		return e
	}
	if !json.Valid(b) {
		return errors.New("invalid Xray document")
	}
	changed := false
	for _, key := range []string{"inbounds", "outbounds"} {
		entries, _ := doc[key].([]any)
		for _, entry := range entries {
			item, _ := entry.(map[string]any)
			field := "listen"
			if key == "outbounds" {
				field = "sendThrough"
			}
			if v, ok := item[field].(string); ok {
				next := bindAddress(v, local)
				if next != v {
					if next == "" {
						return errors.New("no destination bind address")
					}
					item[field] = next
					changed = true
				}
			}
			stream, _ := item["streamSettings"].(map[string]any)
			sock, _ := stream["sockopt"].(map[string]any)
			if v, _ := sock["interface"].(string); v != "" && v != "lo" && v != iface {
				if iface == "" {
					return errors.New("no destination interface")
				}
				sock["interface"] = iface
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	b, e = json.MarshalIndent(doc, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, b, 0600)
}
func rewriteLocalConfig(path string, b []byte, local, iface string) error {
	lines := strings.Split(string(b), "\n")
	changed := false
	for i, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		raw := strings.TrimSpace(value)
		v := strings.Trim(raw, "\"")
		next := v
		switch strings.TrimSpace(key) {
		case "egress-interface", "listen_interface", "interface":
			if v != "" && v != "lo" {
				next = iface
			}
		case "through":
			next = bindAddress(v, local)
		case "listen":
			host, port, e := net.SplitHostPort(v)
			if e != nil {
				continue
			}
			if bindAddress(host, local) != host {
				if local == "" {
					return errors.New("cannot resolve destination listen address")
				}
				next = net.JoinHostPort(local, port)
			}
		default:
			continue
		}
		if next == v {
			continue
		}
		if next == "" {
			return errors.New("cannot resolve destination interface")
		}
		if strings.HasPrefix(raw, "\"") {
			next = strconv.Quote(next)
		}
		lines[i] = key + "= " + next
		changed = true
	}
	if !changed {
		return nil
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600)
}

// Only add destination SSH rules. Never load source firewall tables or
// close an SSH port on failure, even if provisioning fails partway through.
func guardSSH(ctx context.Context, ssh []int, sync func(context.Context, ports.Registry) error) error {
	if len(ssh) == 0 {
		return errors.New("cannot determine destination SSH port")
	}
	for _, port := range ssh {
		if port < 1 || port > 65535 {
			return errors.New("invalid destination SSH port")
		}
	}
	return sync(ctx, ports.Collect(ports.Paths{SSHPorts: ssh}))
}
func protectRestore(ctx context.Context, work string, network ports.RestoreNetwork) error {
	ssh := network.SSH

	dir, e := os.MkdirTemp("", "adam-bind-check-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	if e = backup.ExtractValidated(work, dir); e != nil {
		return e
	}
	paths := ports.Paths{NowhereEnv: dir + "/etc/nowhere/nowhere.env", SnellConf: dir + "/etc/snell/snell-server.conf", SnellPortDir: dir + "/etc/snell/ports", XrayNodes: dir + "/etc/adam-xray/nodes", XrayForwards: dir + "/etc/adam-xray/forward", RealmRules: dir + "/etc/adam-realm/rules", CaddySites: dir + "/etc/adam-caddy/sites"}
	for _, l := range ports.CollectListeners(paths).Entries {
		if l.Service != "ssh" && l.Proto == "tcp" && slices.Contains(ssh, l.Port) {
			return fmt.Errorf("restore would occupy SSH port %d", l.Port)
		}
	}
	return guardSSH(ctx, ssh, network.Guard)
}
func recoverSSH(ctx context.Context, network ports.RestoreNetwork, err error) error {
	ssh := network.SSH
	if err == nil || len(ssh) == 0 {
		return err
	}
	fix, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return errors.Join(err, guardSSH(fix, ssh, network.Guard))
}
