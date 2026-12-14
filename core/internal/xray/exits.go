package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const exitsPath = configDir + "/exits.json"

type Exit struct {
	Name    string     `json:"name"`
	Domains []string   `json:"domains"`
	Failure string     `json:"failure"`
	Server  ExitServer `json:"server"`
}
type ExitServer struct {
	Protocol  string   `json:"protocol"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	User      string   `json:"user,omitempty"`
	Password  string   `json:"password,omitempty"`
	UUID      string   `json:"uuid,omitempty"`
	SNI       string   `json:"sni,omitempty"`
	PublicKey string   `json:"publicKey,omitempty"`
	ShortID   string   `json:"shortId,omitempty"`
	SecretKey string   `json:"secretKey,omitempty"`
	Local     []string `json:"local,omitempty"`
	Reserved  []int    `json:"reserved,omitempty"`
}

var invalidExit = errors.New("invalid exit profile, credentials or upstream endpoint")

func ReadExitServer(data []byte) (ExitServer, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var s ExitServer
	if !json.Valid(data) || d.Decode(&s) != nil || s.Protocol == "" {
		return s, invalidExit
	}
	return s, nil
}
func (s ExitServer) outbound(tag string) (object, error) {
	ip, e := netip.ParseAddr(s.Address)
	if e != nil || ip.Zone() != "" || !netdl.IsPublicIP(ip) || !validPort(s.Port) {
		return nil, invalidExit
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, invalidExit
	}
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Unmap() == ip.Unmap() {
			return nil, errors.New("local upstream loop")
		}
	}
	server := object{"address": s.Address, "port": s.Port}
	out := object{"tag": tag, "protocol": s.Protocol}
	switch s.Protocol {
	case "socks", "http":
		if (s.User == "") != (s.Password == "") {
			return nil, invalidExit
		}
		if s.User != "" {
			server["users"] = []object{{"user": s.User, "pass": s.Password}}
		}
		out["settings"] = object{"servers": []object{server}}
	case "vless":
		if !uuidRE.MatchString(s.UUID) || !config.IsValidDomain(s.SNI) {
			return nil, invalidExit
		}
		client := object{"id": s.UUID, "encryption": "none"}
		stream := object{"network": "tcp", "security": "tls", "tlsSettings": object{"serverName": s.SNI}}
		if s.PublicKey != "" {
			b, e := base64.RawURLEncoding.Strict().DecodeString(s.PublicKey)
			if e != nil || len(b) != 32 || !shortRE.MatchString(s.ShortID) {
				return nil, invalidExit
			}
			client["flow"] = "xtls-rprx-vision"
			stream = object{"network": "tcp", "security": "reality", "realitySettings": object{"serverName": s.SNI, "password": s.PublicKey, "shortId": s.ShortID, "fingerprint": "chrome"}}
		}
		server["users"] = []object{client}
		out["streamSettings"], out["settings"] = stream, object{"vnext": []object{server}}
	case "wireguard":
		for _, k := range []string{s.SecretKey, s.PublicKey} {
			b, e := base64.StdEncoding.Strict().DecodeString(k)
			if e != nil || len(b) != 32 {
				return nil, invalidExit
			}
		}
		if len(s.Local) == 0 || len(s.Reserved) != 0 && len(s.Reserved) != 3 {
			return nil, invalidExit
		}
		for _, a := range s.Local {
			if _, e := netip.ParsePrefix(a); e != nil {
				return nil, invalidExit
			}
		}
		for _, r := range s.Reserved {
			if r < 0 || r > 255 {
				return nil, invalidExit
			}
		}
		settings := object{"secretKey": s.SecretKey, "address": s.Local, "noKernelTun": true, "domainStrategy": "ForceIP", "peers": []object{{"publicKey": s.PublicKey, "endpoint": net.JoinHostPort(s.Address, strconv.Itoa(s.Port))}}}
		if len(s.Reserved) > 0 {
			settings["reserved"] = s.Reserved
		}
		out["settings"] = settings
	default:
		return nil, invalidExit
	}
	return out, nil
}
func Exits() ([]Exit, error) {
	b, e := os.ReadFile(exitsPath)
	if os.IsNotExist(e) {
		return nil, nil
	}
	var xs []Exit
	if e != nil || json.Unmarshal(b, &xs) != nil || xs == nil {
		return nil, invalidExit
	}
	return xs, nil
}
func ChangeExit(ctx context.Context, ctl service.Controller, action string, next Exit) error {
	return withConfig(ctx, func(gid int) error {
		xs, e := Exits()
		if e != nil {
			return e
		}
		i := slices.IndexFunc(xs, func(x Exit) bool { return x.Name == next.Name })
		switch action {
		case "add":
			if i >= 0 {
				return errors.New("exit already exists")
			}
			if next.Failure == "" {
				next.Failure = "closed"
			}
			xs = append(xs, next)
		case "edit", "remove":
			if i < 0 {
				return errors.New("unknown exit")
			}
			if action == "remove" {
				xs = slices.Delete(xs, i, i+1)
			} else {
				if next.Domains == nil {
					next.Domains = xs[i].Domains
				}
				if next.Failure == "" {
					next.Failure = xs[i].Failure
				}
				if next.Server.Protocol == "" {
					next.Server = xs[i].Server
				}
				xs[i] = next
			}
		default:
			return invalidExit
		}
		var data []byte
		if len(xs) > 0 {
			data, e = formatted(xs)
			if e != nil {
				return e
			}
		}
		ch, e := stageFile(exitsPath, 0600, 0, data)
		if e != nil {
			return e
		}
		ctl.Runner.Out = nil
		ctl.Runner.Err = nil
		return applyConfiguration(ctx, ctl, gid, []fileChange{ch})
	})
}

// Append only after the existing private-network and cnblock rules.
func routeExits(base []byte, xs []Exit) ([]byte, error) {
	if len(xs) == 0 {
		return base, nil
	}
	var doc object
	if e := json.Unmarshal(base, &doc); e != nil {
		return nil, e
	}
	routing := doc["routing"].(object)
	rules := routing["rules"].([]any)
	outs := doc["outbounds"].([]any)
	routing["domainStrategy"] = "AsIs"
	rules = append(rules, object{"type": "field", "port": "53,853", "outboundTag": "block"})
	var selectors []string
	var balancers []object
	var last object
	seen := map[string]bool{}
	for _, x := range xs {
		if !validTag(x.Name) || len(x.Domains) == 0 || x.Failure != "closed" && x.Failure != "direct" {
			return nil, invalidExit
		}
		tag := "exit-" + x.Name + ":"
		out, e := x.Server.outbound(tag)
		if e != nil {
			return nil, e
		}
		outs = append(outs, out)
		rule := object{"type": "field", "outboundTag": tag}
		if x.Failure == "direct" {
			selectors = append(selectors, tag)
			balancers = append(balancers, object{"tag": "balance-" + tag, "selector": []string{tag}, "strategy": object{"type": "leastPing"}, "fallbackTag": "direct"})
			delete(rule, "outboundTag")
			rule["balancerTag"] = "balance-" + tag
		}
		if x.Server.Protocol == "wireguard" {
			if doc["dns"] != nil {
				return nil, errors.New("only one WireGuard DNS route is supported")
			}
			doc["dns"] = object{"tag": "exit-dns", "servers": []string{"1.1.1.1"}, "disableFallback": true}
			rules = append([]any{object{"type": "field", "inboundTag": []string{"exit-dns"}, "ip": []string{"1.1.1.1"}, "port": "53", "outboundTag": tag}}, rules...)
		}
		var domains []string
		for _, s := range x.Domains {
			s = strings.ToLower(strings.TrimSpace(s))
			if seen[s] {
				return nil, errors.New("duplicate exit route")
			}
			seen[s] = true
			switch {
			case s == "all" && len(x.Domains) == 1:
				rule["network"] = "tcp,udp"
				last = rule
			case strings.HasPrefix(s, "geosite:") && validTag(strings.TrimPrefix(s, "geosite:")):
				domains = append(domains, s)
			case config.IsValidDomain(s):
				domains = append(domains, "domain:"+s)
			default:
				return nil, invalidExit
			}
		}
		if len(domains) > 0 {
			rule["domain"] = domains
			rules = append(rules, rule)
		}
	}
	if last == nil {
		// Explicit default avoids relying on Xray fragment merge order.
		last = object{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
	}
	rules = append(rules, last)
	if len(selectors) > 0 {
		routing["balancers"] = balancers
		doc["observatory"] = object{"subjectSelector": selectors, "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "1m"}
	}
	routing["rules"], doc["outbounds"] = rules, outs
	return formatted(doc)
}
