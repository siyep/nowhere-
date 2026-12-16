package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const ConfigPath = "/etc/adam/notify.json"
const StatePath = "/var/lib/adam/notify-state.json"

type Severity string

const (
	Warning            Severity = "warning"
	Critical           Severity = "critical"
	Info               Severity = "info"
	EventSelfHealLoop           = "self_heal_loop"
	EventCertRenewFail          = "cert_renew_fail"
	EventCertExpiring           = "cert_expiring"
	EventR2BackupFail           = "r2_backup_fail"
)

type Event struct {
	Force       bool              `json:"-"`
	NodeID      string            `json:"node_id"`
	Type        string            `json:"type"`
	Fingerprint string            `json:"fingerprint"`
	Severity    Severity          `json:"severity"`
	Recovery    bool              `json:"recovery"`
	Suppressed  int               `json:"suppressed_since_last"`
	Meta        map[string]string `json:"meta,omitempty"`
}
type ChannelConfig struct {
	Kind  string `json:"kind"`
	URL   string `json:"url,omitempty"`
	Token string `json:"token,omitempty"`
	Chat  string `json:"chat,omitempty"`
}
type Config struct {
	Node     string          `json:"node_id"`
	Hours    int             `json:"cooldown_hours"`
	Channels []ChannelConfig `json:"channels"`
}
type DedupRecord struct {
	Last       time.Time
	Suppressed int
}
type Sender interface {
	Send(context.Context, ChannelConfig, Event) error
}

var invalid = errors.New("invalid private alert configuration or event")
var alias = regexp.MustCompile("^[a-zA-Z0-9_-]{1,63}$")
var atom = regexp.MustCompile("^[a-zA-Z0-9_.:@*-]{1,180}$")

func validateEventNoSecrets(e Event) error {
	if !alias.MatchString(e.NodeID) || net.ParseIP(e.NodeID) != nil || !alias.MatchString(e.Type) || !atom.MatchString(e.Fingerprint) || (e.Severity != Info && e.Severity != Warning && e.Severity != Critical) {
		return invalid
	}
	for k, v := range e.Meta {
		if k != "alias" && k != "stage" || !alias.MatchString(v) {
			return invalid
		}
	}
	b, _ := json.Marshal(e)
	for _, s := range []string{"private key", "-----begin", "psk=", "password=", "secret=", "token=", "://"} {
		if strings.Contains(strings.ToLower(string(b)), s) {
			return invalid
		}
	}
	return nil
}
func Load(path string) (Config, error) {
	var c Config
	st, err := os.Lstat(path)
	if err != nil {
		return c, err
	}
	if st.Mode() != 0600 || st.Size() > 65536 {
		return c, invalid
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &c) != nil {
		return Config{}, invalid
	}
	if c.Hours == 0 {
		c.Hours = 12
	}
	if !alias.MatchString(c.Node) || c.Hours < 6 || c.Hours > 24 || len(c.Channels) == 0 || len(c.Channels) > 12 {
		return Config{}, invalid
	}
	for _, ch := range c.Channels {
		switch ch.Kind {
		case "telegram":
			if ch.Token == "" || ch.Chat == "" || strings.ContainsAny(ch.Token, "/?#") {
				return Config{}, invalid
			}
		case "ntfy", "bark", "webhook":
			u, e := url.Parse(ch.URL)
			if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return Config{}, invalid
			}
		default:
			return Config{}, invalid
		}
	}
	return c, nil
}
