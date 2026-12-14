package tuning

import (
	"context"
	"errors"
	"github.com/siyep/nowhere-/core/internal/ports"
	"os"
	"slices"
	"strconv"
	"strings"
)

func (s *sshTxn) labels(ctx context.Context) error {
	if !s.SELinux {
		return nil
	}
	args := []string{"restorecon"}
	for _, f := range s.Files {
		if _, e := os.Stat(f.Path); e == nil {
			args = append(args, f.Path)
		}
	}
	if _, e := os.Stat("/root/.ssh"); e == nil {
		args = append(args, "/root/.ssh")
	}
	if len(args) == 1 {
		return nil
	}
	return s.run(ctx, args...)
}
func selinuxType(list string, p int) string {
	var match string
	for line := range strings.SplitSeq(list, "\n") {
		f := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(f) < 3 || f[1] != "tcp" {
			continue
		}
		for _, v := range f[2:] {
			a, b, r := strings.Cut(v, "-")
			lo, e := strconv.Atoi(a)
			if e != nil {
				continue
			}
			if !r && lo == p {
				return f[0]
			}
			if hi, e := strconv.Atoi(b); e == nil && p >= lo && p <= hi {
				match = f[0]
			}
		}
	}
	return match
}
func restrictive(raw string) bool {
	raw = strings.ToLower(raw)
	if strings.Contains(raw, "-p input drop") || strings.Contains(raw, "-a input -j reject") || strings.Contains(raw, "-a input -j drop") {
		return true
	}
	for block := range strings.SplitSeq(raw, "}") {
		if strings.Contains(block, "hook input") && (strings.Contains(block, "policy drop") || strings.Contains(block, "reject") || strings.Contains(block, " drop")) {
			return true
		}
	}
	return false
}
func (s *sshTxn) rawFirewall(ctx context.Context) bool {
	for _, args := range [][]string{{"nft", "list", "ruleset"}, {"iptables", "-S", "INPUT"}, {"ip6tables", "-S", "INPUT"}} {
		if out, e := s.output(ctx, args...); e == nil && restrictive(out) {
			return true
		}
	}
	return false
}
func (s *sshTxn) preflight(ctx context.Context) error {
	if s.Port == 0 || slices.Contains(s.Old, s.Port) {
		return nil
	}
	if s.SELinux {
		if _, e := s.output(ctx, "semanage", "port", "-l"); e != nil {
			return errors.New("install policycoreutils-python-utils for semanage")
		}
	}
	ufw, fw := ports.ActiveFirewallBackends(ctx)
	if !ufw && !fw && s.rawFirewall(ctx) {
		return errors.New("nftables/iptables DROP/REJECT: verify the new SSH port manually before continuing / 请先检查新 SSH 端口的防火墙规则")
	}
	return nil
}
func (s *sshTxn) change(ctx context.Context, add, remove []string) error {
	if e := s.run(ctx, add...); e != nil {
		return e
	}
	s.Undo = append(s.Undo, remove)
	return s.save()
}
func (s *sshTxn) network(ctx context.Context) error {
	if s.Port == 0 {
		return nil
	}
	p := strconv.Itoa(s.Port)
	if s.SELinux && !slices.Contains(s.Old, s.Port) {
		list, e := s.output(ctx, "semanage", "port", "-l")
		if e != nil {
			return e
		}
		typ := selinuxType(list, s.Port)
		if typ != "ssh_port_t" {
			op := "-a"
			if typ != "" {
				op = "-m"
			}
			if e = s.change(ctx, []string{"semanage", "port", op, "-t", "ssh_port_t", "-p", "tcp", p}, []string{"semanage", "port", "-d", "-p", "tcp", p}); e != nil {
				return e
			}
		}
	}
	return s.firewall(ctx, s.Port, true)
}
func (s *sshTxn) firewall(ctx context.Context, p int, open bool) error {
	spec := strconv.Itoa(p) + "/tcp"
	apply := func(exists bool, add, remove []string) error {
		if exists == open {
			return nil
		}
		if !open {
			add, remove = remove, add
		}
		return s.change(ctx, add, remove)
	}
	ufw, fw := ports.ActiveFirewallBackends(ctx)
	if ufw {
		allowed, e := (ports.Firewall{Runner: s.m.Runner}).Allowed(ctx)
		if e != nil {
			return e
		}
		if e = apply(allowed(p, "tcp"), []string{"ufw", "allow", spec}, []string{"ufw", "delete", "allow", spec}); e != nil {
			return e
		}
	}
	if fw {
		for _, base := range [][]string{{"firewall-cmd"}, {"firewall-cmd", "--permanent"}} {
			cmd := func(action string) []string { return append(slices.Clone(base), "--"+action+"-port="+spec) }
			answer, e := s.output(ctx, cmd("query")...)
			if e != nil && answer != "no" {
				return e
			}
			if e = apply(e == nil, cmd("add"), cmd("remove")); e != nil {
				return e
			}
		}
	}
	return nil
}
