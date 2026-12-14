package xray

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/config"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

type Credentials struct {
	UUID       string   `json:"uuid"`
	PrivateKey string   `json:"privateKey"`
	ShortIDs   []string `json:"shortIds"`
	Dest       string   `json:"dest"`
	Names      []string `json:"serverNames"`
	Password   string   `json:"password"`
	Method     string   `json:"method"`
	Port       int      `json:"port"`
	Type       string   `json:"type"`
}

var badCredentials = errors.New("invalid or incompatible Xray credentials (expected one client)")
var uuidRE = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var shortRE = regexp.MustCompile(`(?i)^([0-9a-f]{2}){0,8}$`)

func ReadCredentials(source, tag string) (*Credentials, error) {
	var data []byte
	var err error
	switch {
	case strings.HasPrefix(source, "env:"):
		name := strings.TrimPrefix(source, "env:")
		data = []byte(os.Getenv(name))
		os.Unsetenv(name)
	case strings.HasPrefix(source, "backup:"):
		if !validTag(tag) {
			return nil, badCredentials
		}
		data, err = backup.XrayFragment(strings.TrimPrefix(source, "backup:"), tag)
	default:
		f := os.Stdin
		if source != "-" {
			if strings.HasPrefix(source, "node:") {
				tag = strings.TrimPrefix(source, "node:")
				if !validTag(tag) {
					return nil, badCredentials
				}
				source = fragmentPath(tag)
			}
			f, err = os.Open(source)
			if err != nil {
				return nil, badCredentials
			}
			defer f.Close()
		}
		data, err = io.ReadAll(io.LimitReader(f, 1<<20+1))
	}
	if err != nil || len(data) > 1<<20 {
		return nil, badCredentials
	}
	return decodeCredentials(data, tag)
}

func decodeCredentials(data []byte, tag string) (*Credentials, error) {
	var doc struct {
		Inbounds []json.RawMessage
		Protocol string
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil, badCredentials
	}
	var c Credentials
	if doc.Protocol == "" && doc.Inbounds == nil {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if d.Decode(&c) != nil || c.empty() {
			return nil, badCredentials
		}
		return &c, nil
	}
	if doc.Protocol != "" {
		doc.Inbounds = []json.RawMessage{data}
	}
	found := false
	var front Credentials
	for _, raw := range doc.Inbounds {
		var in struct {
			Tag, Protocol string
			Port          int
			Settings      struct {
				Clients          []struct{ ID string }
				Method, Password string
			}
			StreamSettings struct {
				Network, Security string
				RealitySettings   struct {
					PrivateKey, Dest, Target string
					ShortIDs, ServerNames    []string
				}
			}
		}
		if json.Unmarshal(raw, &in) != nil {
			return nil, badCredentials
		}
		if tag != "" && (in.Tag == tag+":up" || in.Tag == tag+":down") && in.Protocol == "vless" && len(in.Settings.Clients) == 0 {
			if in.Tag == tag+":up" {
				front.Port = in.Port
			}
			if in.StreamSettings.Security == "reality" && front.PrivateKey == "" {
				r := in.StreamSettings.RealitySettings
				front.PrivateKey, front.Names, front.ShortIDs, front.Dest = r.PrivateKey, r.ServerNames, r.ShortIDs, r.Target
				if front.Dest == "" {
					front.Dest = r.Dest
				}
			}
			continue
		}
		if tag != "" && tag != in.Tag {
			continue
		}
		if found {
			return nil, badCredentials
		}
		found = true
		c.Port = in.Port
		switch in.Protocol {
		case "shadowsocks":
			c.Type, c.Method, c.Password = "ss2022", in.Settings.Method, in.Settings.Password
		case "vless":
			if len(in.Settings.Clients) != 1 {
				return nil, badCredentials
			}
			c.UUID = in.Settings.Clients[0].ID
			if in.StreamSettings.Security == "reality" {
				r := in.StreamSettings.RealitySettings
				c.PrivateKey, c.Names, c.ShortIDs, c.Dest = r.PrivateKey, r.ServerNames, r.ShortIDs, r.Target
				if c.Dest == "" {
					c.Dest = r.Dest
				}
				c.Type = "vision"
				if in.StreamSettings.Network == "xhttp" {
					c.Type = "xhttp-reality"
				}
			}
		default:
			return nil, badCredentials
		}
	}
	if found && c.UUID != "" && c.Port == 0 && front.Port != 0 {
		front.UUID = c.UUID
		if front.PrivateKey != "" {
			front.Type = "xhttp-reality"
		} else {
			front.Type = "xhttp-cdn"
		}
		return &front, nil
	}
	if !found {
		return nil, badCredentials
	}
	return &c, nil
}
func (c Credentials) empty() bool {
	return c.UUID == "" && c.PrivateKey == "" && c.ShortIDs == nil && c.Dest == "" && c.Names == nil && c.Password == "" && c.Method == "" && c.Port == 0
}
func (c Credentials) validate(ctx context.Context, kind, method string, reality, allow bool) error {
	if c.Port != 0 && !validPort(c.Port) || c.UUID != "" && (!uuidRE.MatchString(c.UUID) || c.UUID == "00000000-0000-0000-0000-000000000000" || kind == "ss2022") {
		return badCredentials
	}
	if c.Method != "" && (c.Method != method || kind != "ss2022") {
		return badCredentials
	}
	if c.Password != "" {
		b, e := base64.StdEncoding.Strict().DecodeString(c.Password)
		size := 32
		if method == "2022-blake3-aes-128-gcm" || method == "" {
			size = 16
		}
		if kind != "ss2022" || e != nil || len(b) != size || base64.StdEncoding.EncodeToString(b) != c.Password {
			return badCredentials
		}
	}
	if !reality && (c.PrivateKey != "" || c.ShortIDs != nil || c.Names != nil || c.Dest != "") {
		return badCredentials
	}
	if c.PrivateKey != "" {
		b, e := base64.RawURLEncoding.Strict().DecodeString(c.PrivateKey)
		if e != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) || base64.RawURLEncoding.EncodeToString(b) != c.PrivateKey {
			return badCredentials
		}
	}
	if c.ShortIDs != nil && len(c.ShortIDs) == 0 || c.Names != nil && len(c.Names) == 0 {
		return badCredentials
	}
	seen := map[string]bool{}
	for _, s := range c.ShortIDs {
		if !shortRE.MatchString(s) || seen[strings.ToLower(s)] {
			return badCredentials
		}
		seen[strings.ToLower(s)] = true
	}
	hosts := map[string]bool{}
	for _, s := range c.Names {
		if !config.IsValidDomain(s) || strings.TrimSpace(s) != s {
			return badCredentials
		}
		hosts[s] = true
	}
	if c.Dest != "" {
		h, p, e := net.SplitHostPort(c.Dest)
		if e != nil || parsePort(p) == 0 || !config.IsSafeHost(h) {
			return badCredentials
		}
		hosts[h] = true
	}
	if len(hosts) > 16 {
		return badCredentials
	}
	for h := range hosts {
		if !allow && Cloudflare(ctx, h) {
			return ErrCloudflare
		}
	}
	return nil
}
func (c Credentials) reality(v map[string]string, r object) {
	if c.PrivateKey != "" {
		b, _ := base64.RawURLEncoding.DecodeString(c.PrivateKey)
		k, _ := ecdh.X25519().NewPrivateKey(b)
		r["privateKey"] = c.PrivateKey
		v["N_PBK"] = base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	if len(c.ShortIDs) > 0 {
		r["shortIds"] = c.ShortIDs
		v["N_SID"], v["N_SIDS"] = c.ShortIDs[0], strings.Join(c.ShortIDs, ",")
	}
	if c.Dest != "" {
		v["N_REALITY_TARGET"] = c.Dest
		r["target"] = c.Dest
		delete(r, "dest")
	}
	if len(c.Names) > 0 {
		r["serverNames"] = c.Names
		v["N_SNI"] = c.Names[0]
		v["N_SERVER_NAMES"] = strings.Join(c.Names, ",")
	}
}
func (c Credentials) edit(n node, in, r object) error {
	st, _ := in["settings"].(object)
	if st == nil {
		return badCredentials
	}
	if c.UUID != "" {
		clients, _ := st["clients"].([]any)
		if len(clients) != 1 {
			return badCredentials
		}
		client, _ := clients[0].(object)
		if client == nil {
			return badCredentials
		}
		client["id"], n.settings["N_UUID"] = c.UUID, c.UUID
	}
	if c.Password != "" {
		st["password"], n.settings["N_PASS"] = c.Password, c.Password
	}
	if r != nil {
		c.reality(n.settings, r)
	}
	return nil
}
