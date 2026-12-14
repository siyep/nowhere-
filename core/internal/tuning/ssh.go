package tuning

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/ports"
)

type SSHKey struct {
	Line, Fingerprint string
	Weak              bool
	Bits              int
}

func ParseSSHKey(ctx context.Context, line string) (SSHKey, error) {
	bad := errors.New("invalid SSH public key")
	line = strings.TrimSpace(line)
	f := strings.Fields(line)
	if len(f) < 2 || len(line) > 16384 || strings.ContainsAny(line, "\n\r\x00") {
		return SSHKey{}, bad
	}
	switch f[0] {
	case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
	default:
		return SSHKey{}, bad
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(f[1])
	if e != nil || len(raw) <= 4+len(f[0]) || int(binary.BigEndian.Uint32(raw)) != len(f[0]) || string(raw[4:4+len(f[0])]) != f[0] {
		return SSHKey{}, bad
	}
	clean := f[0] + " " + base64.StdEncoding.EncodeToString(raw)
	out, e := (execx.Runner{In: strings.NewReader(clean + "\n")}).Output(ctx, "ssh-keygen", "-l", "-E", "sha256", "-f", "-")
	fields := strings.Fields(string(out))
	if e != nil || len(fields) < 2 || !strings.HasPrefix(fields[1], "SHA256:") {
		return SSHKey{}, bad
	}
	bits, _ := strconv.Atoi(fields[0])
	if f[0] == "ssh-rsa" && bits < 1024 {
		return SSHKey{}, bad
	}
	return SSHKey{clean, fields[1], f[0] == "ssh-rsa" && bits < 3072, bits}, nil
}

func addKey(old []byte, key string) ([]byte, error) {
	blob := strings.Fields(key)[1]
	for line := range strings.SplitSeq(string(old), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0]+" "+fields[1] == key {
			return old, nil
		}
		if slices.Contains(fields, blob) {
			return nil, errors.New("existing key has restrictions; refusing to bypass them")
		}
	}
	return []byte(strings.TrimRight(string(old), "\n") + "\n" + key + "\n"), nil
}

const sshMarker = "# Adam SSH policy"

func sshConfig(data []byte, port int, oldPorts []int, secure bool) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nPort %d\n", sshMarker, port)
	if secure || strings.HasPrefix(string(data), sshMarker+"\n") {
		b.WriteString("PubkeyAuthentication yes\nPasswordAuthentication no\nChallengeResponseAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n")
	}
	if !secure {
		for _, p := range oldPorts {
			if p != port {
				fmt.Fprintf(&b, "Port %d\n", p)
			}
		}
	}
	b.WriteString("# End Adam SSH policy\n")
	body := string(data)
	if strings.HasPrefix(body, sshMarker+"\n") {
		if _, rest, ok := strings.Cut(body, "# End Adam SSH policy\n"); ok {
			body = rest
		}
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) > 0 && strings.EqualFold(f[0], "Port") {
			line = "# Adam replaced: " + line
		}
		b.WriteString(line + "\n")
	}
	return []byte(b.String())
}

type sshPlan struct {
	path, home string
	port       int
	oldPorts   []int
	prepare    func(*[]func() error) error
	apply      func(bool) error
	recover    func() error
}

func (p sshPlan) run(key SSHKey) (backup string, result error) {
	dir := filepath.Join(p.home, ".ssh")
	auth := filepath.Join(dir, "authorized_keys")
	cfg, e := os.Lstat(p.path)
	if e != nil || !cfg.Mode().IsRegular() {
		return "", errors.New("unsafe sshd_config")
	}
	data, e := os.ReadFile(p.path)
	if e != nil {
		return "", e
	}
	var old []byte
	info, e := os.Lstat(dir)
	newDir := os.IsNotExist(e)
	if !newDir && (e != nil || !info.IsDir()) {
		return "", errors.New("unsafe .ssh directory")
	}
	file, e := os.Lstat(auth)
	if e == nil {
		if !file.Mode().IsRegular() {
			return "", errors.New("unsafe authorized_keys")
		}
		old, e = os.ReadFile(auth)
		if e != nil {
			return "", e
		}
	} else if !os.IsNotExist(e) {
		return "", e
	}
	keys, e := addKey(old, key.Line)
	if e != nil {
		return "", e
	}
	backup, e = os.MkdirTemp(filepath.Dir(p.path), "adam-ssh-backup-")
	if e != nil {
		return "", e
	}
	if e = config.WriteAtomic(filepath.Join(backup, "sshd_config"), data, 0600); e != nil {
		return backup, e
	}
	if file != nil {
		if e = config.WriteAtomic(filepath.Join(backup, "authorized_keys"), old, 0600); e != nil {
			return backup, e
		}
	}
	var undo []func() error
	changed := false
	defer func() {
		if result != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				result = errors.Join(result, undo[i]())
			}
			if changed {
				result = errors.Join(result, p.recover())
			}
		}
	}()
	if newDir {
		if e = os.Mkdir(dir, 0700); e != nil {
			return backup, e
		}
		undo = append(undo, func() error { return os.Remove(dir) })
	} else {
		if e = os.Chmod(dir, 0700); e != nil {
			return backup, e
		}
		undo = append(undo, func() error { return os.Chmod(dir, info.Mode().Perm()) })
	}
	if e = config.WriteAtomic(auth, keys, 0600); e != nil {
		return backup, e
	}
	undo = append(undo, func() error {
		if file == nil {
			return os.Remove(auth)
		}
		return config.WriteAtomic(auth, old, file.Mode().Perm())
	})
	if e = p.prepare(&undo); e != nil {
		return backup, e
	}
	changed = true
	undo = append(undo, func() error { return config.WriteAtomic(p.path, data, cfg.Mode().Perm()) })
	for _, secure := range []bool{false, true} {
		if e = config.WriteAtomic(p.path, sshConfig(data, p.port, p.oldPorts, secure), 0600); e != nil {
			return backup, e
		}
		if e = p.apply(secure); e != nil {
			return backup, e
		}
	}
	return backup, nil
}

func checkSSH(raw string, port int, secure bool, key SSHKey) error {
	fields := map[string]string{}
	var ports []string
	for l := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if f[0] == "port" {
			ports = append(ports, f[1])
		}
		fields[f[0]] = strings.Join(f[1:], " ")
	}
	if !slices.Contains(ports, strconv.Itoa(port)) || secure && len(ports) != 1 {
		return errors.New("conflicting SSH Port or Include")
	}
	if !secure {
		return nil
	}
	if fields["passwordauthentication"] != "no" || fields["kbdinteractiveauthentication"] != "no" || fields["pubkeyauthentication"] != "yes" || !slices.Contains([]string{"without-password", "prohibit-password"}, fields["permitrootlogin"]) || !slices.Contains(strings.Fields(fields["authorizedkeysfile"]), ".ssh/authorized_keys") || !slices.Contains([]string{"any", "publickey"}, fields["authenticationmethods"]) {
		return errors.New("effective SSH policy would prevent key login or allow passwords")
	}
	alg := strings.Fields(key.Line)[0]
	accepted := strings.Split(fields["pubkeyacceptedalgorithms"], ",")
	if alg == "ssh-rsa" {
		minimum, _ := strconv.Atoi(fields["requiredrsasize"])
		if key.Bits < minimum {
			return errors.New("RSA key below server minimum")
		}
		if slices.Contains(accepted, "rsa-sha2-512") || slices.Contains(accepted, "rsa-sha2-256") {
			alg = ""
		}
	}
	if alg != "" && fields["pubkeyacceptedalgorithms"] != "" && !slices.Contains(accepted, alg) {
		return errors.New("SSH key algorithm disabled by server policy")
	}
	for _, name := range []string{"denyusers", "denygroups", "allowusers", "allowgroups", "forcecommand"} {
		if v := fields[name]; v != "" && v != "none" {
			return errors.New("custom SSH access rules require manual review")
		}
	}
	return nil
}

func (m Manager) SSH(ctx context.Context, port int, key SSHKey) (string, error) {
	if port < 1 || port > 65535 || key.Line == "" {
		return "", errors.New("invalid port or key")
	}
	lease, err := acquire(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	ctl := m.Control
	unit := "sshd"
	if ctl.Init == "systemd" {
		for _, socket := range []string{"ssh.socket", "sshd.socket"} {
			if ctl.Control(ctx, "is-active", socket) == nil {
				return "", errors.New("SSH socket activation requires manual configuration")
			}
		}
		if ctl.Control(ctx, "is-active", "ssh") == nil {
			unit = "ssh"
		}
	}
	if ctl.Control(ctx, "is-active", unit) != nil {
		return "", errors.New("no active SSH service")
	}
	old := ports.SSHPorts(ctx, "")
	if !slices.Contains(old, port) {
		if owner, ok := ports.CollectListeners(ports.Discover(ctx, "")).CheckConflict(port, "tcp", "ssh"); ok {
			return "", fmt.Errorf("port in use: %s", owner)
		}
		if busy, e := ports.Listening(ctx, "", port, "tcp"); busy || e != nil {
			return "", errors.New("cannot reserve SSH port")
		}
	}
	const path = "/etc/ssh/sshd_config"
	rawPort := strconv.Itoa(port)
	reload := func(c context.Context) error {
		if e := m.Runner.Run(c, "sshd", "-t"); e != nil {
			return e
		}
		return ctl.Control(c, "reload", unit)
	}
	selinux := false
	if mode, e := m.Runner.Output(ctx, "getenforce"); e == nil {
		selinux = strings.TrimSpace(string(mode)) != "Disabled"
	} else if _, e = os.Stat("/sys/fs/selinux/enforce"); e == nil {
		selinux = true
	}
	restore := func(c context.Context) error {
		if selinux {
			paths := []string{"-R", path}
			if _, err := os.Stat("/root/.ssh"); err == nil {
				paths = append(paths, "/root/.ssh")
			}
			return m.Runner.Run(c, "restorecon", paths...)
		}
		return nil
	}
	plan := sshPlan{path: path, home: "/root", port: port, oldPorts: old}
	plan.prepare = func(undo *[]func() error) error {
		change := func(add, remove []string) error {
			if e := m.Runner.Run(ctx, add[0], add[1:]...); e != nil {
				return e
			}
			*undo = append(*undo, func() error {
				c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				return m.Runner.Run(c, remove[0], remove[1:]...)
			})
			return nil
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
	plan.recover = func() error {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return errors.Join(restore(c), reload(c))
	}
	plan.apply = func(secure bool) error {
		if e := restore(ctx); e != nil {
			return e
		}
		client := "127.0.0.1"
		if fields := strings.Fields(os.Getenv("SSH_CONNECTION")); len(fields) == 4 && net.ParseIP(fields[0]) != nil {
			client = fields[0]
		}
		effective, e := m.Runner.Output(ctx, "sshd", "-T", "-C", "user=root,host="+client+",addr="+client+",lport="+rawPort)
		if e != nil {
			return e
		}
		if e = checkSSH(string(effective), port, secure, key); e != nil {
			return e
		}
		if e = reload(ctx); e != nil {
			return e
		}
		for i := 0; i < 20; i++ {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", rawPort), time.Second)
			if err == nil {
				conn.SetReadDeadline(time.Now().Add(time.Second))
				var b [4]byte
				_, e := io.ReadFull(conn, b[:])
				conn.Close()
				if e == nil && string(b[:]) == "SSH-" {
					return nil
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("new SSH port did not answer")
	}
	return plan.run(key)
}
