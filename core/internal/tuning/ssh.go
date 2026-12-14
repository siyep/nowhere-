package tuning

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

type SSHKey struct {
	Line, Fingerprint string
	Weak              bool
	Bits              int
}

func parseLine(line string) (SSHKey, []string, error) {
	bad := errors.New("invalid OpenSSH public key")
	if len(line) > 16384 || !utf8.ValidString(line) {
		return SSHKey{}, nil, bad
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if strings.ContainsAny(line, "\n\r\x00") {
		return SSHKey{}, nil, bad
	}
	pub, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(rest) > 0 {
		return SSHKey{}, nil, bad
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	default:
		return SSHKey{}, nil, bad
	}
	if len(opts) == 0 && strings.Fields(line)[0] != pub.Type() {
		return SSHKey{}, nil, bad
	}
	k := SSHKey{Fingerprint: ssh.FingerprintSHA256(pub), Line: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
	if pub.Type() == ssh.KeyAlgoRSA {
		k.Bits = pub.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey).N.BitLen()
		if k.Bits < 2048 {
			return SSHKey{}, nil, errors.New("RSA must be at least 2048 bits")
		}
		k.Weak = k.Bits < 3072
	}
	comment = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, comment))
	if comment != "" {
		k.Line += " " + comment
	}
	return k, opts, nil
}
func ParseSSHKey(_ context.Context, line string) (SSHKey, error) {
	key, opts, e := parseLine(line)
	if len(opts) > 0 {
		return SSHKey{}, errors.New("authorized_keys options are not accepted for import")
	}
	return key, e
}
func addKey(old []byte, line string) ([]byte, error) {
	k, err := ParseSSHKey(context.Background(), line)
	if err != nil {
		return nil, err
	}
	found := false
	for row := range strings.SplitSeq(string(old), "\n") {
		prev, opts, e := parseLine(row)
		if e != nil || prev.Fingerprint != k.Fingerprint {
			continue
		}
		if len(opts) > 0 {
			return nil, errors.New("existing key has restrictions; refusing to bypass them")
		}
		found = true
	}
	if found {
		return old, nil
	}
	old = bytes.TrimRight(old, "\n")
	if len(old) > 0 {
		old = append(old, '\n')
	}
	return append(old, k.Line+"\n"...), nil
}

const authPolicy = "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPermitRootLogin prohibit-password\n"
const sshMarker = "# Adam SSH policy"

const sshEnd = "# End Adam SSH policy"

func sshConfig(data []byte, port int, oldPorts []int, secure bool) []byte {
	var b strings.Builder
	b.WriteString(sshMarker + "\n")
	if port != 0 {
		fmt.Fprintf(&b, "Port %d\n", port)
		for _, p := range oldPorts {
			if p != port {
				fmt.Fprintf(&b, "Port %d\n", p)
			}
		}
	}
	if secure {
		b.WriteString(authPolicy)
	}
	body := string(data)
	if strings.HasPrefix(body, sshMarker+"\n") {
		if prev, rest, ok := strings.Cut(body, sshEnd+"\n"); ok {
			for line := range strings.SplitSeq(prev, "\n") {
				if line == "" || line == sshMarker {
					continue
				}
				// Preserve an earlier independent choice without enabling an unrequested policy.
				if strings.HasPrefix(line, "Port ") {
					if port != 0 {
						continue
					}
				} else if secure {
					continue
				}
				b.WriteString(line + "\n")
			}
			body = rest
		}
	}
	b.WriteString(sshEnd + "\n")
	if port != 0 {
		b.Write(commentPorts([]byte(body)))
	} else {
		b.WriteString(body)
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
	if fields["kbdinteractiveauthentication"] == "" {
		fields["kbdinteractiveauthentication"] = fields["challengeresponseauthentication"]
	}
	if fields["permitemptypasswords"] != "no" || fields["passwordauthentication"] != "no" || fields["kbdinteractiveauthentication"] != "no" || fields["pubkeyauthentication"] != "yes" || !slices.Contains([]string{"without-password", "prohibit-password"}, fields["permitrootlogin"]) || !slices.ContainsFunc(strings.Fields(fields["authorizedkeysfile"]), func(p string) bool {
		return p == ".ssh/authorized_keys" || p == "%h/.ssh/authorized_keys" || p == sshAuth
	}) || !slices.Contains([]string{"", "any", "publickey"}, fields["authenticationmethods"]) {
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
