package tuning

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
)

const (
	sshBase    = "/var/lib/adam/backups"
	sshDrop    = "/etc/ssh/sshd_config.d/00-adam-ssh.conf"
	sshMain    = "/etc/ssh/sshd_config"
	sshAuth    = "/root/.ssh/authorized_keys"
	sshPending = sshBase + "/.ssh-pending"
	sshWindow  = 180 * time.Second
)

type SSHOptions struct {
	Port                      int
	DisablePassword, CloseOld bool
	Key                       SSHKey
}
type sshFile struct {
	Path, SHA256 string
	Mode         os.FileMode
	Exists       bool
}
type sshUnit struct {
	Name            string
	Active, Enabled bool
}
type sshTxn struct {
	SSHOptions
	Old                   []int
	Service, Socket       sshUnit
	Files                 []sshFile
	Undo                  [][]string
	State, Client         string
	Deadline              time.Time
	SELinux, Drop, Legacy bool
	HomeMode              os.FileMode
	CreatedHome           bool
	dir                   string
	m                     Manager
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (s *sshTxn) save() error {
	b, e := json.MarshalIndent(s, "", "  ")
	if e != nil {
		return e
	}
	return config.WriteAtomic(filepath.Join(s.dir, "manifest.json"), b, 0600)
}
func (s *sshTxn) snapshot(path string) error {
	for _, f := range s.Files {
		if f.Path == path {
			return nil
		}
	}
	f := sshFile{Path: path, Mode: 0600}
	st, e := os.Lstat(path)
	if e == nil {
		if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe SSH file: %s", path)
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		f.Exists, f.Mode, f.SHA256 = true, st.Mode().Perm(), digest(b)
		if e = config.WriteAtomic(filepath.Join(s.dir, digest([]byte(path))), b, 0600); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	s.Files = append(s.Files, f)
	return nil
}
func (s *sshTxn) original(f sshFile) ([]byte, error) {
	if !f.Exists {
		return nil, nil
	}
	b, e := os.ReadFile(filepath.Join(s.dir, digest([]byte(f.Path))))
	if e != nil || digest(b) != f.SHA256 {
		return nil, fmt.Errorf("invalid SSH backup: %s", f.Path)
	}
	return b, nil
}
func (s *sshTxn) restoreFiles() error {
	var result error
	for _, f := range s.Files {
		b, e := s.original(f)
		if e == nil {
			if f.Exists {
				e = config.WriteAtomic(f.Path, b, f.Mode)
			} else {
				e = os.Remove(f.Path)
				if os.IsNotExist(e) {
					e = nil
				}
			}
		}
		result = errors.Join(result, e)
	}
	if s.CreatedHome {
		if e := os.Remove(filepath.Dir(sshAuth)); e != nil && !os.IsNotExist(e) {
			result = errors.Join(result, e)
		}
	} else if s.HomeMode != 0 {
		result = errors.Join(result, os.Chmod(filepath.Dir(sshAuth), s.HomeMode))
	}
	return result
}
func loadSSH(m Manager, dir string) (*sshTxn, error) {
	dir = filepath.Clean(dir)
	if filepath.Dir(dir) != sshBase || !strings.HasPrefix(filepath.Base(dir), "ssh-") {
		return nil, errors.New("invalid SSH backup directory")
	}
	if e := safeDir(dir, 0077); e != nil {
		return nil, e
	}
	b, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return nil, e
	}
	s := &sshTxn{dir: dir, m: m}
	if e = json.Unmarshal(b, s); e != nil || len(s.Files) == 0 || s.Files[0].Path != sshMain && !(s.keyOnly() && s.Files[0].Path == sshAuth) {
		return nil, errors.New("invalid SSH manifest")
	}
	return s, nil
}
func safeDir(dir string, mask os.FileMode) error {
	for p := dir; p != "/"; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&mask != 0 {
			return fmt.Errorf("unsafe SSH directory: %s", p)
		}
		mask = 0022
	}
	return nil
}
func (s *sshTxn) run(ctx context.Context, args ...string) error {
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if e := s.m.Runner.Run(c, args[0], args[1:]...); e != nil {
		return fmt.Errorf("%s: %w", strings.Join(args, " "), e)
	}
	return nil
}
func (s *sshTxn) output(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r := s.m.Runner
	r.Err = nil
	b, e := r.Output(c, args[0], args[1:]...)
	return strings.TrimSpace(string(b)), e
}
func (s *sshTxn) unit(ctx context.Context, name string) sshUnit {
	ctl := s.m.Control
	ctl.Runner.Out = nil
	ctl.Runner.Err = nil
	return sshUnit{name, ctl.Control(ctx, "is-active", name) == nil, ctl.Control(ctx, "is-enabled", name) == nil}
}
func (s *sshTxn) detect(ctx context.Context) error {
	switch s.m.Control.Init {
	case "openrc":
		s.Service = s.unit(ctx, "sshd")
	case "systemd":
		for _, n := range []string{"ssh", "sshd"} {
			sock := s.unit(ctx, n+".socket")
			if sock.Active || sock.Enabled {
				s.Socket = sock
				s.Service = s.unit(ctx, n+".service")
				break
			}
		}
		if s.Socket.Name == "" {
			s.Service = s.unit(ctx, "ssh.service")
			if !s.Service.Active {
				s.Service = s.unit(ctx, "sshd.service")
			}
		}
	default:
		return errors.New("unsupported SSH init")
	}
	if !s.Service.Active && !s.Socket.Active {
		return errors.New("no active SSH service or socket")
	}
	return nil
}
func (s *sshTxn) timer() string { return "adam-" + filepath.Base(s.dir) }
func (s *sshTxn) arm(ctx context.Context) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	args := []string{exe, "--non-interactive", "--yes", "tune", "ssh", "--stage", "watchdog", "--backup-dir", s.dir}
	if s.m.Control.Init == "systemd" {
		return s.run(ctx, append([]string{"systemd-run", "--unit=" + s.timer(), "--on-active=180s", "--timer-property=AccuracySec=1s", "--collect"}, args...)...)
	}
	cmd := exec.Command(exe, args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if e = cmd.Start(); e != nil {
		return e
	}
	return cmd.Process.Release()
}
func (s *sshTxn) finish(state string) error {
	s.State = state
	if e := s.save(); e != nil {
		return e
	}
	if b, _ := os.ReadFile(sshPending); string(b) == s.dir {
		if e := os.Remove(sshPending); e != nil {
			return e
		}
	}
	if !s.keyOnly() && s.m.Control.Init == "systemd" {
		// The persisted state also makes late watchdog deliveries harmless.
		_ = s.run(context.Background(), "systemctl", "stop", s.timer()+".timer")
	}
	return nil
}
func (s *sshTxn) switchService(ctx context.Context) error {
	if s.Socket.Name != "" {
		for _, op := range [][]string{{"stop", s.Socket.Name}, {"stop", s.Service.Name}, {"start", s.Service.Name}} {
			if e := s.run(ctx, "systemctl", op[0], op[1]); e != nil {
				return e
			}
		}
		return nil
	}
	return s.m.Control.Control(ctx, "reload", s.Service.Name)
}
func (s *sshTxn) persistService(ctx context.Context) error {
	if s.Socket.Name == "" {
		return nil
	}
	for _, f := range s.Files {
		if strings.HasPrefix(f.Path, "/etc/systemd/system/"+s.Socket.Name+".d/") {
			b, e := s.original(f)
			if e != nil {
				return e
			}
			if strings.Contains(string(b), "ListenStream") {
				if e = os.Remove(f.Path); e != nil {
					return e
				}
			}
		}
	}
	for _, args := range [][]string{{"disable", s.Socket.Name}, {"enable", s.Service.Name}, {"daemon-reload"}} {
		if e := s.run(ctx, append([]string{"systemctl"}, args...)...); e != nil {
			return e
		}
	}
	return nil
}
func (s *sshTxn) recoverService(ctx context.Context) error {
	var result error
	if s.Socket.Name != "" {
		result = s.run(ctx, "systemctl", "daemon-reload")
		for _, u := range []sshUnit{s.Service, s.Socket} {
			if s.unit(ctx, u.Name).Enabled != u.Enabled {
				action := "disable"
				if u.Enabled {
					action = "enable"
				}
				result = errors.Join(result, s.run(ctx, "systemctl", action, u.Name))
			}
		}
		if s.Socket.Active {
			return errors.Join(result, s.run(ctx, "systemctl", "stop", s.Service.Name), s.run(ctx, "systemctl", "start", s.Socket.Name))
		}
	}
	ctl := s.m.Control
	if ctl.Control(ctx, "is-active", s.Service.Name) != nil || ctl.Control(ctx, "reload", s.Service.Name) != nil {
		if e := ctl.Control(ctx, "restart", s.Service.Name); e != nil {
			result = errors.Join(result, ctl.Control(ctx, "start", s.Service.Name))
		}
	}
	return result
}
func (s *sshTxn) rollback() error {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	result := s.restoreFiles()
	if s.keyOnly() {
		if result == nil {
			result = s.labels(ctx)
		}
		if result != nil {
			return result
		}
		return s.finish("rolled-back")
	}
	for i := len(s.Undo) - 1; i >= 0; i-- {
		if e := s.run(ctx, s.Undo[i]...); e != nil {
			result = errors.Join(result, e)
		} else {
			s.Undo = slices.Delete(s.Undo, i, i+1)
			result = errors.Join(result, s.save())
		}
	}
	// Stopping ssh.service may remove RuntimeDirectory=sshd. Recreate it
	// before the standalone validation even when the failed start never did.
	if s.Socket.Active {
		result = errors.Join(result, os.MkdirAll("/run/sshd", 0755))
	}
	result = errors.Join(result, s.labels(ctx))
	testErr := s.run(ctx, "sshd", "-t")
	result = errors.Join(result, testErr)
	if testErr == nil || s.Socket.Active {
		result = errors.Join(result, s.recoverService(ctx), s.probe(ctx, s.Old))
	}
	if result == nil {
		return s.finish("rolled-back")
	}
	return result
}
func (s *sshTxn) ports(final bool) []int {
	if s.Port == 0 {
		return s.Old
	}
	p := []int{s.Port}
	if !final {
		for _, old := range s.Old {
			if old != s.Port {
				p = append(p, old)
			}
		}
	}
	return p
}
func banner(addr string) bool {
	conn, e := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if e != nil {
		return false
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [4]byte
	_, e = io.ReadFull(conn, b[:])
	return e == nil && string(b[:]) == "SSH-"
}
func (s *sshTxn) probe(ctx context.Context, ps []int) error {
	raw, _ := s.output(ctx, "sshd", "-T")
	for _, p := range ps {
		hosts := addresses(raw, p)
		if len(hosts) == 0 {
			hosts = []string{"127.0.0.1", "::1"}
		}
		ok := false
		for i := 0; i < 12 && !ok; i++ {
			for _, h := range hosts {
				if banner(net.JoinHostPort(h, strconv.Itoa(p))) {
					ok = true
					break
				}
			}
			if !ok {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(250 * time.Millisecond):
				}
			}
		}
		if !ok {
			return fmt.Errorf("SSH banner missing on port %d", p)
		}
	}
	return nil
}
func (s *sshTxn) phase(ctx context.Context, final bool) error {
	if final {
		if e := s.probe(ctx, s.ports(false)); e != nil {
			return e
		}
	}
	if final && s.DisablePassword {
		if e := safeDir(filepath.Dir(sshAuth), 0077); e != nil {
			return e
		}
		st, e := os.Lstat(sshAuth)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 || !slices.ContainsFunc(AuthorizedKeys(ctx), func(k SSHKey) bool { return k.Fingerprint == s.Key.Fingerprint }) {
			return errors.New("authorized root key missing or unsafe")
		}
	}
	if e := s.writeConfig(final); e != nil {
		return e
	}
	if e := s.labels(ctx); e != nil {
		return e
	}
	if e := s.run(ctx, "sshd", "-t"); e != nil {
		return e
	}
	ps := s.ports(final)
	for _, ip := range []string{s.Client, "203.0.113.1"} {
		raw, e := s.output(ctx, "sshd", "-T", "-C", fmt.Sprintf("user=root,host=%s,addr=%s,lport=%d", ip, ip, ps[0]))
		if e != nil {
			return e
		}
		if e = checkListeners(raw, ps); e != nil {
			return e
		}
		if e = checkSSH(raw, ps[0], final && s.DisablePassword, s.Key); e != nil {
			return e
		}
	}
	if !final {
		if e := s.network(ctx); e != nil {
			return e
		}
		if s.Port != 0 {
			if e := s.switchService(ctx); e != nil {
				return e
			}
		}
	} else if e := s.m.Control.Control(ctx, "reload", s.Service.Name); e != nil {
		return e
	}
	if e := s.probe(ctx, ps); e != nil {
		return e
	}
	if final {
		if s.Port != 0 {
			if e := s.persistService(ctx); e != nil {
				return e
			}
			if s.Socket.Name != "" {
				if e := s.probe(ctx, ps); e != nil {
					return e
				}
			}
		}
		if s.CloseOld && s.Port != 0 {
			for _, p := range s.Old {
				if p != s.Port {
					if e := s.firewall(ctx, p, false); e != nil {
						return e
					}
				}
			}
		}
	}
	return nil
}
func (s *sshTxn) writeConfig(final bool) error {
	if s.Port == 0 && !final {
		return nil
	}
	target := s.Files[0].Path
	if s.Drop {
		target = sshDrop
	}
	for _, f := range s.Files {
		if f.Path == sshAuth || strings.HasPrefix(f.Path, "/etc/systemd/") {
			continue
		}
		b, e := s.original(f)
		if e != nil {
			return e
		}
		data := b
		if f.Path == target {
			data = sshConfig(b, s.Port, s.ports(final)[1:], final && s.DisablePassword)
			if final && s.DisablePassword && s.Legacy {
				data = []byte(strings.Replace(string(data), "KbdInteractiveAuthentication no", "ChallengeResponseAuthentication no", 1))
			}
		} else if s.Port != 0 {
			data = commentPorts(b)
		}
		if string(data) != string(b) {
			if e = config.WriteAtomic(f.Path, data, f.Mode); e != nil {
				return e
			}
		}
	}
	return nil
}
func (s *sshTxn) installKey() error {
	if s.Key.Line == "" {
		return nil
	}
	dir := filepath.Dir(sshAuth)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := os.Chmod(dir, 0700); e != nil {
		return e
	}
	raw, e := os.ReadFile(sshAuth)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	b, e := addKey(raw, s.Key.Line)
	if e != nil {
		return e
	}
	return config.WriteAtomic(sshAuth, b, 0600)
}
func (m Manager) PrepareSSH(ctx context.Context, o SSHOptions) (string, time.Time, error) {
	s := &sshTxn{SSHOptions: o, m: m, State: "prepared", Client: "127.0.0.1"}
	e := s.prepare(ctx)
	return s.dir, s.Deadline, e
}
func (s *sshTxn) keyOnly() bool { return s.Port == 0 && !s.DisablePassword }
func (s *sshTxn) prepare(ctx context.Context) (result error) {
	lease, e := acquire(ctx)
	if e != nil {
		return e
	}
	defer lease.Close()
	if s.DisablePassword && s.Key.Line == "" {
		return errors.New("no usable root key")
	}
	if _, e = os.Lstat(sshPending); !os.IsNotExist(e) {
		return errors.New("pending SSH change: commit or roll back first")
	}
	if e = safeDir("/root", 0022); e != nil {
		return e
	}
	if !s.keyOnly() {
		if e = s.detect(ctx); e != nil {
			return e
		}
		if s.Port != 0 && !SSHPort(s.Port) {
			return errors.New("expected port 22 or 1024..65535")
		}
		s.Old = s.listeners(ctx)
		if len(s.Old) == 0 {
			for _, p := range ports.SSHPorts(ctx, "") {
				if s.probe(ctx, []int{p}) == nil {
					s.Old = append(s.Old, p)
				}
			}
		}
		if len(s.Old) == 0 {
			return errors.New("no SSH listener")
		}
		if fields := strings.Fields(os.Getenv("SSH_CONNECTION")); len(fields) == 4 && net.ParseIP(fields[0]) != nil {
			s.Client = fields[0]
		}
		if s.Port != 0 && !slices.Contains(s.Old, s.Port) {
			if owner, ok := ports.CollectListeners(ports.Discover(ctx, "")).CheckConflict(s.Port, "tcp", "ssh"); ok {
				return fmt.Errorf("port in use: %s", owner)
			}
			if busy, err := ports.Listening(ctx, "", s.Port, "tcp"); busy || err != nil {
				return errors.New("cannot reserve SSH port")
			}
		}
	}
	if e = os.MkdirAll(sshBase, 0700); e != nil {
		return e
	}
	if e = safeDir(sshBase, 0022); e != nil {
		return e
	}
	s.dir, e = os.MkdirTemp(sshBase, "ssh-"+time.Now().UTC().Format("20060102-150405")+"-")
	if e != nil {
		return e
	}
	if !s.keyOnly() {
		if s.Socket.Active {
			if e = os.MkdirAll("/run/sshd", 0755); e != nil {
				return e
			}
		}
		if e = s.run(ctx, "sshd", "-t"); e != nil {
			return e
		}
		if e = s.collectIncludes(sshMain, 0); e != nil {
			return e
		}
		if !s.Files[0].Exists {
			return errors.New("missing sshd_config")
		}
		if s.Socket.Name != "" {
			pattern := "/etc/systemd/system/" + s.Socket.Name + ".d/*.conf"
			paths, _ := filepath.Glob(pattern)
			for _, p := range paths {
				if e = s.snapshot(p); e != nil {
					return e
				}
			}
		}
		raw, e := s.original(s.Files[0])
		if e != nil {
			return e
		}
		if firstInclude(raw) {
			if st, e := os.Stat(filepath.Dir(sshDrop)); e == nil && st.IsDir() {
				if e = safeDir(filepath.Dir(sshDrop), 0022); e != nil {
					return e
				}
				s.Drop = true
				if e = s.snapshot(sshDrop); e != nil {
					return e
				}
				for _, f := range s.Files {
					if filepath.Dir(f.Path) == filepath.Dir(sshDrop) && f.Path < sshDrop {
						d, e := s.original(f)
						if e != nil {
							return e
						}
						if s.DisablePassword && authConflict(d) {
							return fmt.Errorf("earlier SSH policy conflicts: %s", f.Path)
						}
					}
				}
			}
		}
		if s.DisablePassword {
			if _, e = s.output(ctx, "sshd", "-T", "-o", "KbdInteractiveAuthentication=no"); e != nil {
				if _, e = s.output(ctx, "sshd", "-T", "-o", "ChallengeResponseAuthentication=no"); e != nil {
					return errors.New("sshd does not accept keyboard-interactive policy")
				}
				s.Legacy = true
			}
		}
	}
	if s.Key.Line != "" {
		dir := filepath.Dir(sshAuth)
		if st, err := os.Lstat(dir); os.IsNotExist(err) {
			s.CreatedHome = true
		} else if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("unsafe .ssh")
		} else {
			s.HomeMode = st.Mode().Perm()
		}
		if e = s.snapshot(sshAuth); e != nil {
			return e
		}
	}
	selinux := false
	if mode, e := s.m.Runner.Output(ctx, "getenforce"); e == nil {
		selinux = strings.TrimSpace(string(mode)) != "Disabled"
	} else if _, e = os.Stat("/sys/fs/selinux/enforce"); e == nil {
		selinux = true
	}
	s.SELinux = selinux
	if e = s.preflight(ctx); e != nil {
		return e
	}
	if s.keyOnly() {
		if s.Key.Line == "" {
			return errors.New("missing SSH operation")
		}
		s.State = "importing"
		if e = s.save(); e != nil {
			return e
		}
		if e = s.installKey(); e == nil {
			e = s.labels(ctx)
		}
		if e == nil {
			s.State = "committed"
			e = s.save()
		}
		if e != nil {
			return errors.Join(e, s.restoreFiles())
		}
		return nil
	}
	s.Deadline = time.Now().Add(sshWindow)
	if e = s.save(); e != nil {
		return e
	}
	if e = config.WriteAtomic(sshPending, []byte(s.dir), 0600); e != nil {
		return e
	}
	if e = s.arm(ctx); e != nil {
		os.Remove(sshPending)
		return e
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.rollback())
		}
	}()
	if e = s.installKey(); e != nil {
		return e
	}
	change, cancel := context.WithDeadline(ctx, s.Deadline)
	defer cancel()
	return s.phase(change, false)
}
func (m Manager) FinishSSH(ctx context.Context, dir, action string) error {
	if action == "watchdog" {
		s, e := loadSSH(m, dir)
		if e != nil {
			return e
		}
		if s.State != "prepared" {
			return nil
		}
		for time.Now().Before(s.Deadline) {
			time.Sleep(min(time.Second, time.Until(s.Deadline)))
			if b, e := os.ReadFile(sshPending); e == nil && string(b) != s.dir || os.IsNotExist(e) {
				return nil
			}
		}
	}
	// A delayed watchdog must still restore the host after a competing tuning operation.
	lease, e := lock.Acquire(ctx, "/run/adam-tuning.lock")
	if e != nil {
		return e
	}
	defer lease.Close()
	s, e := loadSSH(m, dir)
	if e != nil {
		return e
	}
	if action == "watchdog" && s.State != "prepared" || action == "rollback" && s.State == "rolled-back" {
		return nil
	}
	b, _ := os.ReadFile(sshPending)
	if len(b) > 0 && string(b) != s.dir {
		return errors.New("another SSH transaction is pending")
	}
	if action == "rollback" || action == "watchdog" {
		return s.rollback()
	}
	if action != "commit" || s.State != "prepared" || string(b) != s.dir {
		return errors.New("no pending SSH transaction")
	}
	if time.Now().After(s.Deadline) {
		return errors.Join(errors.New("SSH confirmation expired"), s.rollback())
	}
	change, cancel := context.WithDeadline(ctx, s.Deadline)
	defer cancel()
	if e = s.phase(change, true); e == nil && time.Now().Before(s.Deadline) {
		e = s.finish("committed")
		if e == nil {
			return nil
		}
	}
	if e == nil {
		e = errors.New("SSH confirmation expired")
	}
	return errors.Join(e, s.rollback())
}
