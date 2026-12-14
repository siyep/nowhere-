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
	args := []string{"restorecon", sshMain}
	if _, err := os.Stat(sshAuth); err == nil {
		args = append(args, "/root/.ssh", sshAuth)
	}
	return s.run(ctx, args...)
}
func (s *sshTxn) network(ctx context.Context) error {
	if s.Port == 0 {
		return nil
	}
	m, old, port, selinux := s.m, s.Old, s.Port, s.SELinux
	rawPort := strconv.Itoa(port)
	change := func(add, remove []string) error {
		if e := s.run(ctx, add...); e != nil {
			return e
		}
		s.Undo = append(s.Undo, remove)
		return s.save()
	}
	if selinux && !slices.Contains(old, port) {
		list, e := m.Runner.Output(ctx, "semanage", "port", "-l")
		if e != nil {
			return errors.New("install policycoreutils-python-utils for semanage")
		}
		found := false
		for line := range strings.SplitSeq(string(list), "\n") {
			f := strings.Fields(strings.ReplaceAll(line, ",", " "))
			if len(f) > 2 && f[0] == "ssh_port_t" && f[1] == "tcp" && slices.Contains(f[2:], rawPort) {
				found = true
			}
		}
		if !found {
			if e := change([]string{"semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", rawPort}, []string{"semanage", "port", "-d", "-p", "tcp", rawPort}); e != nil {
				return e
			}
		}
	}
	spec := rawPort + "/tcp"
	ufw, firewalld := ports.ActiveFirewallBackends(ctx)
	if ufw {
		allow, e := (ports.Firewall{Runner: m.Runner}).Allowed(ctx)
		if e != nil {
			return e
		}
		if !allow(port, "tcp") {
			if e := change([]string{"ufw", "allow", spec}, []string{"ufw", "delete", "allow", spec}); e != nil {
				return e
			}
		}
	}
	if firewalld {
		for _, base := range [][]string{{"firewall-cmd"}, {"firewall-cmd", "--permanent"}} {
			if m.Runner.Run(ctx, base[0], append(base[1:], "--query-port="+spec)...) != nil {
				if e := change(append(slices.Clone(base), "--add-port="+spec), append(slices.Clone(base), "--remove-port="+spec)); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
