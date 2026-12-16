package notify

import (
	"context"
	"encoding/json"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func Emit(ctx context.Context, e Event) error {
	c, err := Load(ConfigPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return Dispatch(ctx, c, StatePath, HTTP{}, e)
}
func Dispatch(ctx context.Context, c Config, path string, s Sender, e Event) error {
	if e.NodeID == "" {
		e.NodeID = c.Node
	}
	if err := validateEventNoSecrets(e); err != nil {
		return err
	}
	if c.Hours == 0 {
		c.Hours = 12
	}
	if c.Hours < 6 || c.Hours > 24 {
		return invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	lease, err := lock.Acquire(ctx, path+".lock")
	if err != nil {
		return err
	}
	defer lease.Close()
	records := map[string]DedupRecord{}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode() != 0600 || st.Size() > 8<<20 {
			return invalid
		}
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &records) != nil || records == nil {
			return invalid
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	save := func() error { b, _ := json.Marshal(records); return config.WriteAtomic(path, b, 0600) }
	key := strings.Join([]string{e.NodeID, e.Type, e.Fingerprint, string(e.Severity)}, "|")
	r, exists := records[key]
	if e.Recovery && !exists {
		return nil
	}
	bypass := e.Type == "test" || e.Force
	if !bypass && !e.Recovery && time.Since(r.Last) < time.Duration(c.Hours)*time.Hour {
		r.Suppressed++
		records[key] = r
		return save()
	}
	e.Suppressed = r.Suppressed
	sent := false
	for _, ch := range c.Channels {
		if s.Send(ctx, ch, e) == nil {
			sent = true
		}
	}
	if !sent {
		return delivery
	}
	if bypass {
		return nil
	}
	if e.Recovery {
		delete(records, key)
	} else {
		records[key] = DedupRecord{Last: time.Now()}
	}
	return save()
}
