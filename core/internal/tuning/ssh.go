package tuning

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/execx"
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

const authPolicy = "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPermitRootLogin prohibit-password\n"
const sshMarker = "# Adam SSH policy"

func sshConfig(data []byte, port int, oldPorts []int, secure bool) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nPort %d\n", sshMarker, port)
	if secure {
		b.WriteString(authPolicy)
	} else if strings.HasPrefix(string(data), sshMarker+"\n") {
		prev, _, _ := strings.Cut(string(data), "# End Adam SSH policy")
		for line := range strings.SplitSeq(prev, "\n") {
			if line != "" && line != sshMarker && !strings.HasPrefix(line, "Port ") {
				b.WriteString(line + "\n")
			}
		}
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
	if !slices.Contains(ports, strconv.Itoa(port)) {
		return errors.New("conflicting SSH Port or Include")
	}
	if !secure {
		return nil
	}
	if fields["permitemptypasswords"] != "no" || fields["passwordauthentication"] != "no" || fields["kbdinteractiveauthentication"] != "no" || fields["pubkeyauthentication"] != "yes" || !slices.Contains([]string{"without-password", "prohibit-password"}, fields["permitrootlogin"]) || !slices.Contains(strings.Fields(fields["authorizedkeysfile"]), ".ssh/authorized_keys") || !slices.Contains([]string{"", "any", "publickey"}, fields["authenticationmethods"]) {
		return errors.New("effective SSH policy would prevent key login or allow passwords")
	}
	if key.Line == "" {
		return errors.New("missing authorized public key")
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
