package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/siyep/nowhere-/core/internal/service"
	"net/netip"
	"os"
	"slices"
)

const optionsPath = configDir + "/core-options.json"

var badOptions = errors.New("invalid Xray options or unsupported scope")

type socketOptions struct {
	Idle     int   `json:"tcpKeepAliveIdle,omitempty"`
	Interval int   `json:"tcpKeepAliveInterval,omitempty"`
	Fast     *bool `json:"tcpFastOpen,omitempty"`
}
type options struct {
	Log      string `json:"loglevel,omitempty"`
	Strategy string `json:"domainStrategy,omitempty"`
	UDP      *bool  `json:"udp,omitempty"`
	Fragment bool   `json:"fragment,omitempty"`
	Noise    bool   `json:"noise,omitempty"`
	Mux      int    `json:"mux,omitempty"`
	DNS      *struct {
		Servers  []string `json:"servers"`
		Strategy string   `json:"queryStrategy,omitempty"`
		Disable  bool     `json:"disableCache"`
	} `json:"dns,omitempty"`
	Sniff *struct {
		Enabled bool     `json:"enabled"`
		Dest    []string `json:"destOverride"`
		Route   *bool    `json:"routeOnly"`
	} `json:"sniffing,omitempty"`
	Socket *socketOptions `json:"sockopt,omitempty"`
}

func parseOptions(b []byte, node bool) (options, error) {
	var o options
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if len(b) > 32768 || !json.Valid(b) || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) || d.Decode(&o) != nil {
		return o, badOptions
	}
	if node && (o.Log != "" || o.Strategy != "" || o.DNS != nil || o.Mux != 0 || o.Fragment || o.Noise || o.UDP != nil) || !node && o.Sniff != nil {
		return o, badOptions
	}
	if !slices.Contains([]string{"", "debug", "info", "warning", "error", "none"}, o.Log) || !slices.Contains([]string{"", "AsIs", "IPIfNonMatch", "IPOnDemand"}, o.Strategy) || o.Mux < 0 || o.Mux > 128 {
		return o, badOptions
	}
	if v := o.Socket; v != nil && (v.Idle < 0 || v.Idle > 86400 || v.Interval < 0 || v.Interval > 3600) {
		return o, badOptions
	}
	if v := o.Sniff; v != nil {
		if v.Route == nil {
			yes := true
			v.Route = &yes
		}
		if v.Enabled && len(v.Dest) == 0 {
			v.Dest = []string{"http", "tls", "quic"}
		}
		for _, s := range v.Dest {
			if !slices.Contains([]string{"http", "tls", "quic"}, s) {
				return o, badOptions
			}
		}
	}
	if v := o.DNS; v != nil {
		if len(v.Servers) == 0 || len(v.Servers) > 8 || !slices.Contains([]string{"", "UseIP", "UseIPv4", "UseIPv6"}, v.Strategy) {
			return o, badOptions
		}
		for _, server := range v.Servers {
			if _, e := netip.ParseAddr(server); e != nil {
				return o, badOptions
			}
		}
	}
	return o, nil
}
func (o options) base(b []byte, exits bool) ([]byte, error) {
	var doc object
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if exits && (o.DNS != nil || o.Strategy != "" && o.Strategy != "AsIs") {
		return nil, errors.New("outbound routing requires AsIs and managed DNS")
	}
	routing := doc["routing"].(object)
	if o.Log != "" {
		doc["log"] = object{"loglevel": o.Log}
	}
	if o.Strategy != "" {
		routing["domainStrategy"] = o.Strategy
	}
	if o.DNS != nil {
		doc["dns"] = o.DNS
	}
	if o.UDP != nil && !*o.UDP {
		routing["rules"] = append([]any{object{"type": "field", "network": "udp", "outboundTag": "block"}}, routing["rules"].([]any)...)
	}
	mux := false
	for _, item := range doc["outbounds"].([]any) {
		out := item.(object)
		if out["protocol"] == "vless" && o.Mux > 0 {
			st, _ := out["streamSettings"].(object)
			if st["security"] == "reality" {
				continue
			}
			out["mux"] = object{"enabled": true, "concurrency": o.Mux}
			mux = true
		}
		if out["protocol"] != "freedom" {
			continue
		}
		settings := object{}
		if o.Fragment {
			settings["fragment"] = object{"packets": "tlshello", "length": "100-200", "interval": "10-20"}
		}
		if o.Noise {
			settings["noises"] = []object{{"type": "rand", "packet": "10-20", "delay": "10-20", "applyTo": "ip"}}
		}
		if len(settings) > 0 {
			out["settings"] = settings
		}
		if o.Socket != nil {
			out["streamSettings"] = object{"sockopt": o.Socket}
		}
	}
	if o.Mux > 0 && !mux {
		return nil, errors.New("mux requires a non-Vision VLESS outbound")
	}
	return formatted(doc)
}
func configuredBase(b []byte, xs []Exit) ([]byte, error) {
	b, e := routeExits(b, xs)
	if e != nil {
		return nil, e
	}
	raw, e := os.ReadFile(optionsPath)
	if os.IsNotExist(e) {
		return b, nil
	}
	if e != nil {
		return nil, e
	}
	o, e := parseOptions(raw, false)
	if e != nil {
		return nil, e
	}
	return o.base(b, len(xs) > 0)
}
func (o options) node(b []byte) ([]byte, error) {
	var doc object
	if json.Unmarshal(b, &doc) != nil {
		return nil, badOptions
	}
	ins, _ := doc["inbounds"].([]any)
	if len(ins) == 0 {
		return nil, badOptions
	}
	for i, v := range ins {
		in, _ := v.(object)
		if in == nil {
			return nil, badOptions
		}
		if i == 0 {
			if o.Sniff != nil {
				in["sniffing"] = o.Sniff
			} else {
				in["sniffing"] = object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
			}
		}
		if in["port"] == nil {
			continue
		}
		st, _ := in["streamSettings"].(object)
		if o.Socket != nil {
			if st == nil {
				st = object{}
				in["streamSettings"] = st
			}
			st["sockopt"] = o.Socket
		} else {
			delete(st, "sockopt")
		}
	}
	return formatted(doc)
}
func SetOptions(ctx context.Context, ctl service.Controller, tag string, b []byte) error {
	if tag != "" && !validTag(tag) {
		return badOptions
	}
	o, e := parseOptions(b, tag != "")
	if e != nil {
		return e
	}
	return withConfig(ctx, func(gid int) error {
		var ch fileChange
		var e error
		if tag == "" {
			ch, e = stageFile(optionsPath, 0600, 0, b)
		} else {
			ch, e = stageFile(fragmentPath(tag), 0640, gid, nil)
			if e == nil {
				ch.after, e = o.node(ch.before)
			}
		}
		if e != nil {
			return e
		}
		return applyConfiguration(ctx, ctl, gid, []fileChange{ch})
	})
}
