// Package corepin keeps complete, private generations apart from live state.
package corepin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/integrity"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"golang.org/x/sys/unix"
)

type Layout struct{ Bin, Dir, Root string }

func Paths(name string) Layout {
	m := map[string]Layout{"xray": {"/opt/adam-xray/xray", "/etc/adam-xray", ""}, "snell": {"/usr/local/bin/snell-server", "/etc/snell", ""}, "realm": {"/usr/local/bin/realm", "/etc/adam-realm", ""}, "nowhere": {"/usr/local/bin/nowhere", "/etc/nowhere", ""}}
	p := m[name]
	if p.Bin != "" {
		p.Root = "/var/lib/adam/core-history/" + name
	}
	return p
}
func (p Layout) files() []string {
	paths := []string{p.Bin, p.Dir}
	if filepath.Base(p.Bin) == "xray" {
		for _, n := range []string{"geoip.dat", "geosite.dat"} {
			paths = append(paths, filepath.Join(filepath.Dir(p.Bin), n))
		}
	}
	return paths
}
func (p Layout) Pin(tag string) error {
	if p.Root == "" {
		return errors.New("unknown core")
	}
	if e := os.MkdirAll(p.Root, 0700); e != nil {
		return e
	}
	return config.WriteAtomic(p.Root+"/pin", []byte(tag), 0600)
}
func (p Layout) Tag() string {
	b, _ := os.ReadFile(p.Root + "/pin")
	return strings.TrimSpace(string(b))
}
func Pinned(name string) bool { return Paths(name).Tag() != "" }
func Check(data []byte, want string) error {
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), want) {
		return errors.New("SHA-256 mismatch")
	}
	return nil
}

// Verify an operator-supplied ELF digest in addition to the upstream archive
// hash. Call before version probes and again at the activation boundary.
func Verify(ctx context.Context, name, path string) error {
	want, strict := Digest(ctx)
	if name == "snell" && want == "" {
		var err error
		want, err = integrity.SnellLock()
		if err != nil {
			return err
		}
		if strict && want == "" {
			return errors.New("trusted Snell SHA-256 required")
		}
	}
	if want != "" {
		return integrity.VerifyChecksumFile(path, want)
	}
	if strict {
		// The archive has already passed its published checksum. Remember
		// the extracted ELF before its version probe and recheck at activation.
		policy := ctx.Value(policyKey{}).(*downloadPolicy)
		if sum, ok := policy.verified.Load(path); ok {
			return integrity.VerifyChecksumFile(path, sum.(string))
		}
		sum, e := integrity.Hash(path)
		if e != nil {
			return e
		}
		saved, _ := policy.verified.LoadOrStore(path, string(sum))
		return integrity.VerifyChecksumFile(path, saved.(string))
	}
	return nil
}
func copyTree(src, dst string) error {
	st, e := os.Lstat(src)
	if e != nil {
		return e
	}
	switch {
	case st.IsDir():
		if e = os.Mkdir(dst, 0700); e != nil {
			return e
		}
		entries, e := os.ReadDir(src)
		if e != nil {
			return e
		}
		for _, d := range entries {
			if e = copyTree(filepath.Join(src, d.Name()), filepath.Join(dst, d.Name())); e != nil {
				return e
			}
		}
	case st.Mode()&os.ModeSymlink != 0:
		link, e := os.Readlink(src)
		if e != nil {
			return e
		}
		return os.Symlink(link, dst)
	case st.Mode().IsRegular():
		f, e := os.Open(src)
		if e != nil {
			return e
		}
		defer f.Close()
		out, e := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = io.Copy(out, f)
		if e = errors.Join(e, out.Sync(), out.Close()); e != nil {
			return e
		}
	default:
		return errors.New("unexpected special file in core state")
	}
	if os.Geteuid() == 0 {
		stat := st.Sys().(*syscall.Stat_t)
		if e = os.Chown(dst, int(stat.Uid), int(stat.Gid)); e != nil {
			return e
		}
	}
	return os.Chmod(dst, st.Mode().Perm())
}
func (p Layout) List() []string {
	entries, _ := os.ReadDir(p.Root)
	var dirs []string
	for _, entry := range entries {
		n, ok := strings.CutPrefix(entry.Name(), "g-")
		if ok && entry.IsDir() && n != "" && strings.Trim(n, "0123456789") == "" {
			dirs = append(dirs, filepath.Join(p.Root, entry.Name()))
		}
	}
	slices.Sort(dirs)
	slices.Reverse(dirs)
	return dirs
}
func (p Layout) snapshot() (string, error) { return p.capture("g-") }
func (p Layout) capture(prefix string) (string, error) {
	if e := os.MkdirAll(p.Root, 0700); e != nil {
		return "", e
	}
	tmp, e := os.MkdirTemp(p.Root, ".stage-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(tmp)
	for i, path := range p.files() {
		if _, e = os.Lstat(path); i > 0 && os.IsNotExist(e) {
			continue
		}
		if e = copyTree(path, fmt.Sprintf("%s/%d", tmp, i)); e != nil {
			return "", e
		}
	}
	digest, e := integrity.Hash(tmp + "/0")
	if e != nil {
		return "", e
	}
	if e = config.WriteAtomic(tmp+"/sha256", []byte(digest), 0600); e != nil {
		return "", e
	}
	if e = config.WriteAtomic(tmp+"/pin", []byte(p.Tag()), 0600); e != nil {
		return "", e
	}
	dst := fmt.Sprintf("%s/%s%d", p.Root, prefix, time.Now().UnixNano())
	return dst, os.Rename(tmp, dst)
}
func (p Layout) prune() error {
	dirs := p.List()
	for _, d := range dirs[min(len(dirs), 2):] {
		if e := os.RemoveAll(d); e != nil {
			return e
		}
	}
	return nil
}

// Stage each replacement on its destination filesystem. Directory exchange
// removes files absent from the selected generation, including stale fragments.
type swap struct {
	live, next string
	old, new   bool
}

func (s swap) apply(undo bool) error {
	if s.old && s.new {
		return unix.Renameat2(unix.AT_FDCWD, s.next, unix.AT_FDCWD, s.live, unix.RENAME_EXCHANGE)
	}
	if !s.old && !s.new {
		return nil
	}
	if s.new != undo {
		return os.Rename(s.next, s.live)
	}
	return os.Rename(s.live, s.next)
}
func (p Layout) Restore(index int, stop, repair func() error) error {
	dirs := p.List()
	if index < 1 || index > len(dirs) || index > 2 {
		return errors.New("snapshot not found")
	}
	dir := dirs[index-1]
	sum, err := os.ReadFile(dir + "/sha256")
	if err == nil {
		if err = integrity.VerifyChecksumFile(dir+"/0", string(sum)); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tag, e := os.ReadFile(dir + "/pin")
	if e != nil {
		return e
	}
	var changes []swap
	for i, path := range p.files() {
		src := fmt.Sprintf("%s/%d", dir, i)
		tmp, e := os.MkdirTemp(filepath.Dir(path), ".adam-swap-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		_, e = os.Lstat(path)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		item := swap{live: path, next: tmp + "/next", old: e == nil}
		info, e := os.Lstat(src)
		if e == nil {
			if i == 1 && !info.IsDir() || i != 1 && !info.Mode().IsRegular() {
				return errors.New("invalid generation member")
			}
			if e = copyTree(src, item.next); e != nil {
				return e
			}
			item.new = true
		} else if i < 2 || !os.IsNotExist(e) {
			return e
		}
		changes = append(changes, item)
	}
	prior, e := p.capture(".restore-staging-")
	if e != nil {
		return e
	}
	original := p.Tag()
	if e = stop(); e != nil {
		if err := repair(); err != nil {
			return errors.Join(e, err)
		}
		return errors.Join(e, os.RemoveAll(prior))
	}
	done := 0
	for _, item := range changes {
		if e = item.apply(false); e != nil {
			break
		}
		done++
	}
	if e == nil {
		e = p.Pin(string(tag))
	}
	if e == nil {
		if e = repair(); e != nil {
			e = errors.Join(e, stop())
		}
	}
	if e == nil {
		// Only publish the previous state after the restored service passed health.
		if err := os.Rename(prior, fmt.Sprintf("%s/g-%d", p.Root, time.Now().UnixNano())); err != nil {
			return err
		}
		return errors.Join(os.RemoveAll(dir), p.prune(), integrity.UpdateBinaryDigest(p.Bin))
	}
	var recovery error
	for i := done - 1; i >= 0; i-- {
		recovery = errors.Join(recovery, changes[i].apply(true))
	}
	recovery = errors.Join(recovery, p.Pin(original), repair())
	if recovery == nil {
		recovery = os.RemoveAll(prior)
	}
	return errors.Join(e, recovery)
}

type policyKey struct{}
type downloadPolicy struct {
	sha      string
	verified sync.Map
}

func Strict(ctx context.Context, sha string) context.Context {
	return context.WithValue(ctx, policyKey{}, &downloadPolicy{sha: sha})
}
func Digest(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(policyKey{}).(*downloadPolicy)
	if !ok {
		return "", false
	}
	return v.sha, true
}

// Cores without a config-test verb are started briefly in a fresh network
// namespace. Never let a probe open public listeners or contact a peer.
func smoke(ctx context.Context, bin string, args ...string) error {
	work, e := os.MkdirTemp("", "adam-probe-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(work)
	if len(args) == 2 && args[0] == "-c" {
		src := args[1]
		dst := filepath.Join(work, filepath.Base(src))
		info, e := os.Lstat(src)
		if e != nil || !info.Mode().IsRegular() {
			return errors.New("invalid probe configuration")
		}
		if e = copyTree(src, dst); e != nil {
			return e
		}
		args[1] = dst
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = work
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if e := cmd.Start(); e != nil {
		return errors.New("isolated core preflight unavailable (requires Linux network namespace)")
	}
	return observe(ctx, cmd, 2*time.Second)
}
func observe(ctx context.Context, cmd *exec.Cmd, grace time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		return errors.New("candidate exited during isolated configuration test")
	case <-time.After(grace):
		if err := cmd.Process.Kill(); err != nil {
			<-done
			return errors.New("probe exited before deadline")
		}
		<-done
		return ctx.Err()
	}
}
func Before(ctx context.Context, name, candidate string) error {
	return Paths(name).before(ctx, name, candidate)
}
func (p Layout) before(ctx context.Context, name, candidate string) error {
	if e := Verify(ctx, name, candidate); e != nil {
		return e
	}
	info, e := os.Lstat(p.Bin)
	if name == "xray" {
		if err := p.smokeXray(ctx, candidate, e == nil); err != nil {
			return err
		}
	}
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !info.Mode().IsRegular() {
		return errors.New("invalid live binary")
	}
	if _, strict := Digest(ctx); strict {
		var args [][]string
		switch name {
		case "realm":
			if _, e := os.Stat(p.Dir + "/config.toml"); e == nil {
				args = append(args, []string{"-c", p.Dir + "/config.toml"})
			}
		case "snell":
			paths, _ := filepath.Glob(p.Dir + "/ports/*.conf")
			for _, f := range append(paths, p.Dir+"/snell-server.conf") {
				args = append(args, []string{"-c", f})
			}
		case "nowhere":
			v, e := config.ParseSafeEnvFile(p.Dir+"/.service.env", nil)
			if e != nil {
				return e
			}
			uri := v["NOWHERE_PORTAL"]
			if uri == "" {
				uri = v["NOWHERE_EGRESS"]
			}
			if uri == "" {
				return errors.New("missing Nowhere runtime settings")
			}
			args = append(args, []string{uri})
		}
		for _, a := range args {
			if e := smoke(ctx, candidate, a...); e != nil {
				return e
			}
		}
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if _, e := p.snapshot(); e != nil {
		return e
	}
	return p.prune()
}

// Current installations use conf.d. Older installations can have a monolithic
// config.json. Test both independently if both are present, using staged geo data.
func (p Layout) smokeXray(ctx context.Context, candidate string, installed bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	file, dir := filepath.Join(p.Dir, "config.json"), filepath.Join(p.Dir, "conf.d")
	var checks [][]string
	if st, e := os.Lstat(file); e == nil {
		if !st.Mode().IsRegular() {
			return errors.New("invalid Xray config.json")
		}
		checks = append(checks, []string{"-c", file})
	} else if !os.IsNotExist(e) {
		return e
	}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			checks = append(checks, []string{"-confdir", dir})
			break
		}
	}
	if len(checks) == 0 && installed {
		return errors.New("missing Xray configuration for preflight")
	}
	for _, check := range checks {
		cmd := exec.CommandContext(ctx, candidate, "run", "-test", check[0], check[1])
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(candidate))
		if e := cmd.Run(); e != nil {
			return fmt.Errorf("Xray configuration validation failed (%s): %w", check[0], e)
		}
	}
	return nil
}
