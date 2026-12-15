package tuning

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"golang.org/x/sys/unix"
)

const (
	oldSwap  = swapPath + ".original"
	marker   = "# adam-managed-memory"
	swapLine = swapPath + " none swap sw,pri=10 0 0 " + marker
)

type memTx struct {
	Memory
	ctx           context.Context
	state         *memoryState
	undo, cleanup []func() error
}

func (t *memTx) deferUndo(f func() error) { t.undo = append(t.undo, f) }
func (t *memTx) finish(err error) error {
	if err != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), 3*time.Minute)
		defer cancel()
		t.ctx = ctx
		for i := len(t.undo) - 1; i >= 0; i-- {
			err = errors.Join(err, t.undo[i]())
		}
		return err
	}
	for _, f := range t.cleanup {
		err = errors.Join(err, f())
	}
	return err
}
func (t *memTx) run(cmd string, args ...string) error {
	_, e := t.ops.Run(t.ctx, cmd, args...)
	return e
}

func (t *memTx) on(path string, priority int) error {
	args := []string{path}
	if priority >= 0 {
		args = []string{"-p", strconv.Itoa(priority), path}
	}
	return t.run("swapon", args...)
}
func (t *memTx) safeOff(path string) error {
	if _, e := os.Stat(t.path("/proc/swaps")); e != nil {
		return e
	}
	entry, ok := t.swaps()[path]
	if !ok {
		return nil
	}
	_, avail := t.info()
	if avail <= 0 || entry.Used*100 > avail*85 {
		return fmt.Errorf("unsafe swapoff: %d KiB used, %d KiB available", entry.Used, avail)
	}
	return t.run("swapoff", path)
}
func (t *memTx) off(path string) error {
	entry, active := t.swaps()[path]
	if !active {
		return nil
	}
	if e := t.safeOff(path); e != nil {
		return e
	}
	t.deferUndo(func() error { return t.on(path, entry.Priority) })
	return nil
}
func (t *memTx) activate(path string, priority int) error {
	if e := t.on(path, priority); e != nil {
		return e
	}
	t.deferUndo(func() error { return t.safeOff(path) })
	return nil
}

type zeroSource struct{}

func (zeroSource) Read(p []byte) (int, error) { clear(p); return len(p), nil }
func (t *memTx) allocate(path, fs string, size int) error {
	f, e := os.OpenFile(t.path(path), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	t.deferUndo(func() error { return os.Remove(t.path(path)) })
	bytes := int64(size) * mib
	switch fs {
	case "btrfs":
		out, e := t.ops.Run(t.ctx, "btrfs", "filesystem", "usage", "-b", "/")
		if e != nil {
			return e
		}
		single := false
		for line := range strings.SplitSeq(strings.ToLower(out), "\n") {
			line = strings.ReplaceAll(strings.TrimSpace(line), " ", "")
			if strings.HasPrefix(line, "data,") || strings.HasPrefix(line, "data+metadata,") {
				if !strings.Contains(line, ",single:") {
					return errors.New("unsupported btrfs RAID data profile")
				}
				single = true
			}
		}
		if !single {
			return errors.New("cannot verify btrfs single data profile")
		}
		if e = t.run("chattr", "+C", path); e != nil {
			return e
		}
	case "ext4", "xfs":
		if e = t.ops.Allocate(f, bytes); e == nil {
			return f.Sync()
		}
	default:
		return errors.New("unsupported filesystem for swap")
	}
	if _, e = io.CopyN(f, zeroSource{}, bytes); e != nil {
		return e
	}
	return f.Sync()
}
func (t *memTx) move(from, to string) error {
	a, b := t.path(from), t.path(to)
	rename := func(x, y string) error {
		return unix.Renameat2(unix.AT_FDCWD, x, unix.AT_FDCWD, y, unix.RENAME_NOREPLACE)
	}
	if e := rename(a, b); e != nil {
		return e
	}
	t.deferUndo(func() error { return rename(b, a) })
	return nil
}
func (t *memTx) disk(size int, fs string, replace bool) error {
	s := t.state
	if s.Inode == 0 && size == 0 {
		return nil
	}
	path := swapPath
	cur, active := t.swaps()[path]
	if active && cur.Kind != "file" {
		return errors.New("refusing to change a swap partition")
	}
	if s.Inode != 0 {
		ino, e := t.inode(path)
		if e != nil || ino != s.Inode {
			return errors.New("managed swap file replaced or missing")
		}
		if size == s.Plan.Swap {
			if active && cur.Priority == 10 {
				return nil
			}
			if e = t.off(path); e != nil {
				return e
			}
			return t.activate(path, 10)
		}
	}
	if s.Inode == 0 && t.exists(path) {
		if !replace {
			return errors.New("swap file is not managed")
		}
		ino, e := t.inode(path)
		if e != nil {
			return e
		}
		s.Previous = true
		s.PreviousInode = ino
		s.PreviousActive = active
		s.PreviousPriority = cur.Priority
	}
	if s.Inode != 0 || s.Previous {
		if active && size > 0 {
			// A temporary low-priority swap bridges the swapoff/rename window.
			_, free, eFS, e := t.ops.Space(t.root)
			if e != nil {
				return e
			}
			if free < int64(size)+256+512 {
				return errors.New("insufficient space for safe resize")
			}
			const bridge = swapPath + ".bridge"
			if e = t.allocate(bridge, eFS, 256); e != nil {
				return e
			}
			if e = t.run("mkswap", bridge); e != nil {
				return e
			}
			if e = t.activate(bridge, 9); e != nil {
				return e
			}
			t.cleanup = append(t.cleanup, func() error { return os.Remove(t.path(bridge)) })
		}
		if e := t.off(path); e != nil {
			return e
		}
		dest := oldSwap
		if s.Inode != 0 {
			dest = swapPath + ".rollback"
			t.cleanup = append(t.cleanup, func() error { return os.Remove(t.path(dest)) })
		}
		if e := t.move(path, dest); e != nil {
			return e
		}
	}
	if size == 0 {
		if s.Previous {
			ino, e := t.inode(oldSwap)
			if e != nil || ino != s.PreviousInode {
				return errors.New("original swap file missing or changed")
			}
			if e = t.move(oldSwap, path); e != nil {
				return e
			}
			if s.PreviousActive {
				if e = t.activate(path, s.PreviousPriority); e != nil {
					return e
				}
			}
		}
		s.Inode = 0
		s.Previous = false
	} else {
		if e := t.allocate(path, fs, size); e != nil {
			return e
		}
		if e := t.run("mkswap", path); e != nil {
			return e
		}
		if e := t.activate(path, 10); e != nil {
			return e
		}
		if active {
			if e := t.off(swapPath + ".bridge"); e != nil {
				return e
			}
		}
		ino, e := t.inode(path)
		if e != nil {
			return e
		}
		s.Inode = ino
	}
	return t.fstab(size > 0, replace)
}

func (t *memTx) fstab(enable, replace bool) error {
	path := t.path("/etc/fstab")
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() {
		return errors.New("unsafe fstab")
	}
	old, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	var out strings.Builder
	found := false
	for line := range strings.SplitAfterSeq(string(old), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != swapPath {
			out.WriteString(line)
			continue
		}
		if found || len(f) < 3 || f[2] != "swap" {
			return errors.New("conflicting fstab entry")
		}
		found = true
		if strings.TrimSpace(line) != swapLine {
			if !enable || !replace || t.state.Plan.Swap != 0 {
				return errors.New("unmanaged fstab entry for /swapfile.adam")
			}
			t.state.PreviousLine = line
		}
		if enable {
			out.WriteString(swapLine + "\n")
		} else {
			out.WriteString(t.state.PreviousLine)
			t.state.PreviousLine = ""
		}
	}
	if enable && !found {
		if len(old) > 0 && old[len(old)-1] != '\n' {
			t.state.JoinedLine = true
			out.WriteByte('\n')
		}
		out.WriteString(swapLine + "\n")
	}
	if !found && !enable && t.state.PreviousLine != "" {
		return errors.New("managed fstab entry missing")
	}
	if !enable && found && t.state.JoinedLine && strings.HasSuffix(string(old), swapLine+"\n") {
		raw := strings.TrimSuffix(out.String(), "\n")
		out.Reset()
		out.WriteString(raw)
		t.state.JoinedLine = false
	}
	if out.String() == string(old) {
		return nil
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".adam-fstab-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(out.String())
	e = errors.Join(e, f.Sync(), f.Close())
	if e != nil {
		return e
	}
	if e = t.run("findmnt", "--verify", "--tab-file", f.Name()); e != nil {
		return fmt.Errorf("fstab verification: %w", e)
	}
	dir := t.path("/var/lib/adam/memory-backups")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	backup := filepath.Join(dir, fmt.Sprintf("fstab-%d", time.Now().UnixNano()))
	if e = config.WriteAtomic(backup, old, 0600); e != nil {
		return e
	}
	if e = os.Chmod(f.Name(), st.Mode().Perm()); e != nil {
		return e
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != string(old) {
		return errors.New("fstab changed during verification")
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	t.deferUndo(func() error { return config.WriteAtomic(path, old, st.Mode().Perm()) })
	files, _ := filepath.Glob(dir + "/fstab-*")
	slices.Sort(files)
	for _, p := range files[:max(0, len(files)-5)] {
		if e = os.Remove(p); e != nil {
			return e
		}
	}
	return nil
}
