package integrity

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const Path = "/var/lib/adam/integrity.json"

type Baseline struct {
	Schema     int                   `json:"schema_version"`
	Binaries   map[string]FileDigest `json:"binaries"`
	Units      []string              `json:"units"`
	CronFiles  []string              `json:"cron_files"`
	Containers []string              `json:"containers"`
}
type Finding struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}
type Report struct {
	OK     bool      `json:"integrity_ok"`
	Issues []Finding `json:"issues"`
}

func names(root string, dirs ...string) ([]string, error) {
	var result []string
	seen := map[string]bool{}
	for _, dir := range dirs {
		real, err := filepath.EvalSymlinks(filepath.Join(root, dir))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		entries, err := os.ReadDir(real)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				result = append(result, dir+"/"+entry.Name())
			}
		}
	}
	return result, nil
}
func scan(root string) (Baseline, error) {
	b := Baseline{Schema: 1, Binaries: map[string]FileDigest{}}
	var err error
	b.Units, err = names(root, "/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/etc/init.d")
	if err != nil {
		return b, err
	}
	b.CronFiles, err = names(root, "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs")
	if err != nil {
		return b, err
	}
	if root == "" || root == "/" {
		for _, tool := range []string{"docker", "podman"} {
			if _, e := exec.LookPath(tool); e != nil {
				continue
			}
			if tool == "docker" {
				if _, err := os.Stat("/var/run/docker.sock"); os.IsNotExist(err) {
					continue
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			data, e := exec.CommandContext(ctx, tool, "ps", "-a", "--format", "{{.Names}}").Output()
			cancel()
			if e != nil {
				return b, errors.New("container inventory unavailable")
			}
			for _, n := range strings.Fields(string(data)) {
				b.Containers = append(b.Containers, tool+":"+n)
			}
		}
	}
	return b, nil
}
func Read(root string) (Baseline, error) {
	var b Baseline
	p := filepath.Join(root, Path)
	raw, e := config.ReadPrivateFile(p, 4<<20)
	if e != nil {
		return b, e
	}
	invalid := errors.New("invalid integrity baseline")
	if json.Unmarshal(raw, &b) != nil || b.Schema != 1 || b.Binaries == nil {
		return b, invalid
	}
	for p, d := range b.Binaries {
		if filepath.Clean(p) != p || !filepath.IsAbs(p) || len(d) != 64 {
			return b, invalid
		}
		if _, e := hex.DecodeString(string(d)); e != nil {
			return b, invalid
		}
	}
	return b, nil
}
func AuditBaseline(root string, b Baseline) (Report, error) {
	live, e := scan(root)
	r := Report{Issues: []Finding{}}
	if e != nil {
		return r, e
	}
	for p, want := range b.Binaries {
		path := filepath.Join(root, p)
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() {
			r.Issues = append(r.Issues, Finding{"missing", filepath.Base(p)})
			continue
		}
		if got, e := Hash(path); e != nil || got != want {
			r.Issues = append(r.Issues, Finding{"digest", filepath.Base(p)})
		}
	}
	for _, v := range []struct {
		k          string
		now, allow []string
	}{{"unit", live.Units, b.Units}, {"cron", live.CronFiles, b.CronFiles}, {"container", live.Containers, b.Containers}} {
		for _, n := range v.now {
			if !slices.Contains(v.allow, n) {
				r.Issues = append(r.Issues, Finding{v.k, filepath.Base(n)})
			}
		}
	}
	r.OK = len(r.Issues) == 0
	return r, nil
}
func save(root string, b Baseline) error {
	data, e := json.MarshalIndent(b, "", "  ")
	if e != nil {
		return e
	}
	return config.WriteAtomic(filepath.Join(root, Path), data, 0600)
}
func Init(root string, paths []string) error {
	dir := filepath.Dir(filepath.Join(root, Path))
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	l, e := lock.Acquire(context.Background(), filepath.Join(root, Path)+".lock")
	if e != nil {
		return e
	}
	defer l.Close()
	b, e := scan(root)
	if e != nil {
		return e
	}
	for _, p := range paths {
		path := filepath.Join(root, p)
		st, e := os.Lstat(path)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !st.Mode().IsRegular() {
			return errors.New("invalid executable")
		}
		d, e := Hash(path)
		if e != nil {
			return e
		}
		b.Binaries[p] = d
	}
	return save(root, b)
}
func UpdateBinaryDigest(path string) error {
	if _, e := os.Lstat(Path); os.IsNotExist(e) {
		return nil
	}
	l, e := lock.Acquire(context.Background(), Path+".lock")
	if e != nil {
		return e
	}
	defer l.Close()
	b, e := Read("")
	if e != nil {
		return e
	}
	d, e := Hash(path)
	if e != nil {
		return e
	}
	b.Binaries[path] = d
	return save("", b)
}
