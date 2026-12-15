package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Node struct {
	Name, Host, User, Identity, Via string
	Port                            int
}
type Nodes []Node

var simple = regexp.MustCompile("^[A-Za-z0-9_-]{1,63}$")
var Path = regexp.MustCompile("^/[A-Za-z0-9_./-]+$")

func (ns Nodes) Find(name string) int {
	for i, n := range ns {
		if n.Name == name {
			return i
		}
	}
	return -1
}
func (ns Nodes) Validate() error {
	for i, n := range ns {
		if !simple.MatchString(n.Name) || ns.Find(n.Name) != i || !config.IsSafeHost(n.Host) || !simple.MatchString(n.User) || strings.HasPrefix(n.User, "-") || strings.Contains(n.Identity, "..") || !Path.MatchString(n.Identity) || n.Port < 1 || n.Port > 65535 {
			return errors.New("invalid or duplicate SSH node")
		}
		for j := 0; n.Via != ""; j++ {
			k := ns.Find(n.Via)
			if k < 0 || j >= len(ns) {
				return errors.New("missing or circular relay")
			}
			n = ns[k]
		}
	}
	return nil
}
func ReadPrivate(path string, v any) error {
	s, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > 1<<20 {
		return errors.New("private file required (0600)")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if json.Unmarshal(b, v) != nil {
		return errors.New("invalid private configuration")
	}
	return nil
}
func Load(path string) (Nodes, error) {
	var ns Nodes
	e := ReadPrivate(path, &ns)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return ns, ns.Validate()
}
func (ns Nodes) Save(path string) error {
	if e := ns.Validate(); e != nil {
		return e
	}
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(ns, "", "  ")
	if e != nil {
		return e
	}
	return config.WriteAtomic(path, b, 0600)
}

type Remote func(Node, []byte, ...string) ([]byte, error)

const Limit = 128 << 20

type bounded struct{ bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > Limit {
		return 0, errors.New("remote output too large")
	}
	return b.Buffer.Write(p)
}

// Never forward arbitrary remote stderr. Keep only recognized diagnostics from the tail.
type tailLog []byte

func (t *tailLog) Write(p []byte) (int, error) {
	n := len(p)
	if n > 4096 {
		p = p[n-4096:]
	}
	*t = append(*t, p...)
	if len(*t) > 4096 {
		*t = (*t)[len(*t)-4096:]
	}
	return n, nil
}
func (t tailLog) reason() string {
	lines := strings.Split(strings.ToLower(string(t)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		for _, msg := range []string{"permission denied", "host key verification failed", "connection refused", "connection timed out", "no route to host", "could not resolve hostname", "connection closed", "no such file or directory", "command not found", "no space left on device", "restore failed", "invalid backup stream", "sha-256 mismatch", "connection reset"} {
			if strings.Contains(lines[i], msg) {
				return msg
			}
		}
	}
	return "remote command failed"
}
func SSH(n Node, input []byte, args ...string) ([]byte, error) {
	var out bounded
	e := Stream(n, bytes.NewReader(input), &out, args...)
	if e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func Stream(n Node, input io.Reader, output io.Writer, args ...string) error {
	test := n
	test.Via = ""
	if e := (Nodes{test}).Validate(); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	for _, v := range args {
		if !regexp.MustCompile("^[a-zA-Z0-9_:.\\-]+$").MatchString(v) {
			return errors.New("invalid remote argument")
		}
	}
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-F", "/dev/null", "-T", "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oForwardAgent=no", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=10", "-p", strconv.Itoa(n.Port), "-i", n.Identity, "--", n.User + "@" + n.Host, "/usr/local/bin/adam-core", "--non-interactive"}, args...)...)
	var tail tailLog
	cmd.Stdout = output
	cmd.Stdin = input
	cmd.Stderr = &tail
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("%s: SSH: %s", n.Name, tail.reason())
	}
	return nil
}

type service struct {
	Installed bool
	State     string
	Nodes     int
}

func (ns Nodes) Run(out io.Writer, r Remote, action string, canary bool) error {
	for i, n := range ns {
		op := action
		var before struct{ Services map[string]service }
		if op == "upgrade" {
			if canary && i == 0 {
				fmt.Fprintln(out, "canary", n.Name)
			}
			{
				b, e := r(n, nil, "status", "--json")
				if e != nil {
					return e
				}
				if json.Unmarshal(b, &before) != nil || before.Services == nil {
					return errors.New("invalid upgrade baseline")
				}
			}
			if _, e := r(n, nil, "--yes", "update-script"); e != nil {
				return e
			}
			op = "doctor"
		}
		b, e := r(n, nil, op, "--json")
		if e != nil {
			return e
		}
		var st struct {
			Schema   int               `json:"schema_version"`
			Memory   map[string]string `json:"memory"`
			Services map[string]service
			Issues   int `json:"perm_issue_count"`
			Certs    []struct {
				Days int `json:"days_left"`
			} `json:"certificates"`
		}
		if json.Unmarshal(b, &st) != nil || st.Schema < 1 || st.Services == nil {
			return errors.New("invalid status")
		}
		fmt.Fprintf(out, "%s permissions=%d", n.Name, st.Issues)
		bad := false
		for _, key := range []string{"state", "capability", "capacity", "swapfile", "zram", "sysctl", "thp", "oom", "earlyoom", "zram_service", "persistent_files", "low_ram_no_swap", "swap_used_high", "zram_zswap_conflict", "swap_priority_order", "xanmod_zram_ready"} {
			switch v := st.Memory[key]; v {
			case "drift", "low", "error", "blocked", "warn":
				fmt.Fprintf(out, " memory.%s=%s", key, v)
				switch key {
				case "swapfile", "zram", "sysctl", "thp", "oom", "earlyoom", "zram_service", "persistent_files":
					bad = bad || v == "drift" || v == "error"
				case "state":
					bad = bad || v == "error"
				}
			}
		}
		for _, k := range []string{"nowhere", "xray", "snell", "realm", "caddy", "cloudflared"} {
			s := st.Services[k]
			if before.Services[k].State == "active" && s.State != "active" {
				bad = true
			}
			if s.Installed {
				switch s.State {
				case "active", "running", "inactive", "unknown", "unconfigured", "failed", "stopped":
				default:
					s.State = "unknown"
				}
				fmt.Fprintf(out, " %s=%s", k, s.State)
				bad = bad || s.State == "failed"
			}
		}
		for _, c := range st.Certs {
			fmt.Fprintf(out, " cert_days=%d", c.Days)
		}
		fmt.Fprintln(out)
		if action == "upgrade" && (bad || st.Issues != 0) {
			return errors.New("post-upgrade doctor failed")
		}
	}
	return nil
}
