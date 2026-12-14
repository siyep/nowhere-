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
	"strings"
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

func parseOptions(b []byte) (options, error) {
	var o options
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if len(b) > 32768 || !json.Valid(b) || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) || d.Decode(&o) != nil {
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
	// Let explicit routes (including cnblock and residential exits) win.
	rules := routing["rules"].([]any)
	managed := func(v any) bool { return v == "adam-fragment" || v == "adam-noise" }
	rules = slices.DeleteFunc(rules, func(v any) bool { tag := v.(object)["ruleTag"]; return managed(tag) || tag == "adam-direct-udp" })
	outs := slices.DeleteFunc(doc["outbounds"].([]any), func(v any) bool { return managed(v.(object)["tag"]) })
	at := len(rules)
	direct := true
	if at > 0 {
		last := rules[at-1].(object)
		if last["network"] == "tcp,udp" {
			direct = last["outboundTag"] == "direct"
			if direct {
				at--
			}
		}
	}
	var added []any
	route := func(tag, network string, settings object) {
		target := tag
		if settings == nil {
			target = "block"
		} else {
			outs = append(outs, object{"tag": tag, "protocol": "freedom", "settings": settings})
		}
		added = append(added, object{"ruleTag": tag, "type": "field", "network": network, "outboundTag": target})
	}
	// An all-traffic residential exit has no direct fallback to customize.
	if direct {
		if o.Fragment {
			route("adam-fragment", "tcp", object{"fragment": object{"packets": "tlshello", "length": "100-200", "interval": "10-20"}})
		}
		if o.UDP != nil && !*o.UDP {
			route("adam-direct-udp", "udp", nil)
		} else if o.Noise {
			route("adam-noise", "udp", object{"noises": []object{{"type": "rand", "packet": "10-20", "delay": "10-20", "applyTo": "ip"}}})
		}
	}
	routing["rules"] = slices.Insert(rules, at, added...)
	doc["outbounds"] = outs
	mux := false
	for _, item := range doc["outbounds"].([]any) {
		out := item.(object)
		if out["protocol"] == "vless" && o.Mux > 0 {
			st, _ := out["streamSettings"].(object)
			if _, reality := st["realitySettings"]; reality || st["security"] == "reality" || visionFlow(out["settings"]) {
				continue
			}
			out["mux"] = object{"enabled": true, "concurrency": o.Mux}
			mux = true
		}
		if out["protocol"] != "freedom" || out["tag"] != "direct" {
			continue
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
func visionFlow(v any) bool {
	switch x := v.(type) {
	case object:
		if flow, _ := x["flow"].(string); strings.HasPrefix(flow, "xtls-rprx-vision") {
			return true
		}
		for _, child := range x {
			if visionFlow(child) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if visionFlow(child) {
				return true
			}
		}
	}
	return false
}
func readOptions() (options, error) {
	raw, e := os.ReadFile(optionsPath)
	if os.IsNotExist(e) {
		return options{}, nil
	}
	if e != nil {
		return options{}, e
	}
	return parseOptions(raw)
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
	in, ok := ins[0].(object)
	if !ok {
		return nil, badOptions
	}
	if o.Sniff != nil {
		in["sniffing"] = o.Sniff
	} else {
		in["sniffing"] = object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	}
	return formatted(doc)
}

// Missing keys leave existing settings alone. False and zero explicitly
// disable features, null removes the option and an empty object resets all.
func mergeOptions(before, patch []byte) ([]byte, error) {
	if _, e := parseOptions(patch); e != nil {
		return nil, e
	}
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(patch, &fields); e != nil {
		return nil, e
	}
	if len(fields) == 0 {
		return nil, nil
	}
	base := make(map[string]json.RawMessage)
	if len(before) > 0 {
		if e := json.Unmarshal(before, &base); e != nil || base == nil {
			return nil, badOptions
		}
	}
	for key, v := range fields {
		if string(v) == "null" {
			delete(base, key)
		} else {
			base[key] = v
		}
	}
	if len(base) == 0 {
		return nil, nil
	}
	return json.Marshal(base)
}
func SetOptions(ctx context.Context, ctl service.Controller, b []byte) error {
	return withConfig(ctx, func(gid int) error {
		ch, e := stageFile(optionsPath, 0600, 0, nil)
		if e != nil {
			return e
		}
		ch.after, e = mergeOptions(ch.before, b)
		if e != nil {
			return e
		}
		var prev, o options
		if ch.before != nil {
			prev, e = parseOptions(ch.before)
			if e != nil && ch.after != nil {
				return e
			}
		}
		if ch.after != nil {
			o, e = parseOptions(ch.after)
			if e != nil {
				return e
			}
		}
		changes := []fileChange{ch}
		if prev.Sniff != nil || o.Sniff != nil {
			nodes, e := loadNodes()
			if e != nil {
				return e
			}
			for _, n := range nodes {
				c, e := stageFile(fragmentPath(n.tag), 0640, gid, nil)
				if e != nil {
					return e
				}
				c.after, e = o.node(c.before)
				if e != nil {
					return e
				}
				changes = append(changes, c)
			}
		}
		forwards, e := forwardRules()
		if e != nil {
			return e
		}
		values, e := state()
		if e != nil {
			return e
		}
		base, e := stageBase(forwards, values["XRAY_CN_BLOCK"] != "0", gid, o)
		if e != nil {
			return e
		}
		return activateConfiguration(ctx, ctl, gid, append(changes, base...), true)
	})
}
