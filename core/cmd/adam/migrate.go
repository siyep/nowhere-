package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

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
func migratedArchive(dir, work, ip string) (string, error) {
	addr, e := netip.ParseAddr(ip)
	if e != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" {
		return "", errors.New("invalid --new-ip")
	}
	root := filepath.Join(dir, "state")
	if e = os.Mkdir(root, 0700); e != nil {
		return "", e
	}
	if e = backup.ExtractValidated(work, root); e != nil {
		return "", e
	}
	local, iface := localRoute(addr)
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
		if strings.HasPrefix(rel, "etc/snell/") && strings.HasSuffix(p, ".conf") {
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			re := regexp.MustCompile("(?m)^[ \\t]*egress-interface[ \\t]*=.*$")
			if !re.Match(b) {
				return nil
			}
			if iface == "" {
				return errors.New("cannot detect egress interface")
			}
			return os.WriteFile(p, re.ReplaceAllLiteral(b, []byte("egress-interface = "+iface)), 0600)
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
			case "RULE_LIP", "RULE_THROUGH":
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
func provisionMissing(ctx context.Context, ctl service.Controller, exe string, names []string) error {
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
		if _, e := os.Stat(p.Bin); !os.IsNotExist(e) {
			continue
		}
		b, _ := os.ReadFile(p.Dir + "/version.txt")
		tag := strings.TrimSpace(string(b))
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
				continue
			}
			if tag == "" {
				tag = TargetNWVersion
			}
			_, _, e = nowhere.Update(ctx, ctl, nowhere.InstallOptions{Adam: exe, Tag: tag, SyncPorts: true}, nil)
		}
		if e != nil {
			return fmt.Errorf("restore %s: %w", name, e)
		}
	}
	reg := ports.Collect(ports.Discover(ctx, ""))
	return errors.Join(reg.Reserve(), reg.SyncActiveFirewall(ctx))
}
