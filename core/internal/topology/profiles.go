package topology

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type row = map[string]any

func (n *NodeIR) Add(format string, data []byte) error {
	var e error
	var rows []row
	switch format {
	case "surge":
		for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
			if line == "" {
				continue
			}
			_, v, ok := strings.Cut(line, " = ")
			if !ok || strings.ContainsAny(v, "\r\x00[]") || strings.Contains(strings.ToLower(v), "underlying-proxy") {
				return errors.New("invalid Surge fragment")
			}
			rows = append(rows, row{"value": v})
		}
	case "mihomo":
		e = yaml.Unmarshal(data, &rows)
	case "singbox":
		e = json.Unmarshal(data, &rows)
	}
	if e != nil {
		return errors.New("invalid client fragment")
	}
	for _, v := range rows {
		if v == nil || v["detour"] != nil || v["dialer-proxy"] != nil {
			return errors.New("invalid proxy reference")
		}
	}

	if n.Inbounds == nil {
		n.Inbounds = map[string][]InboundIR{}
	}
	for _, v := range rows {
		in := InboundIR{ResolvedCreds: v}
		if format == "surge" {
			line := v["value"].(string)
			if _, e := quoteSurge(line); e != nil {
				return e
			}
			a := strings.Split(line, ", ")
			in.Protocol = a[0]
			in.Port, _ = strconv.Atoi(a[2])
			if native := egernProxy("", line); native != nil {
				n.Inbounds["egern"] = append(n.Inbounds["egern"], InboundIR{Port: in.Port, Protocol: in.Protocol, ResolvedCreds: native})
			}
		} else {
			in.Protocol, _ = v["type"].(string)
			in.Port, _ = strconv.Atoi(fmt.Sprint(v["port"]))
		}
		n.Inbounds[format] = append(n.Inbounds[format], in)
	}
	return nil
}

type labelSet map[string]bool

func (used labelSet) claim(alias string, index int) string {
	alias = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			return c
		}
		return '_'
	}, strings.TrimSpace(alias))
	base := fmt.Sprintf("%s-%d", alias, index)
	name := base
	for n := 2; used[strings.ToLower(name)]; n++ {
		name = fmt.Sprintf("%s-%d", base, n)
	}
	used[strings.ToLower(name)] = true
	return name
}

func (ns Nodes) render(format string, groups map[string][]row, warn func(string, string), write func(string, []byte, error) error, count *int) error {
	proxies := []row{}
	var names []string
	var surge strings.Builder
	surge.WriteString("[Proxy]\n")
	// Resolve the entire graph before emitting references. Inventory order is arbitrary.
	labels := map[string][]string{}
	used := labelSet{}
nextNode:
	for _, n := range ns {
		if len(groups[n.Name]) == 0 {
			continue
		}
		for hop := n.Via; hop != ""; hop = ns[ns.Find(hop)].Via {
			if len(groups[hop]) == 0 {
				warn(format, n.Name)
				continue nextNode
			}
		}
		for i := range groups[n.Name] {
			labels[n.Name] = append(labels[n.Name], used.claim(n.Name, i+1))
		}
	}
	for _, n := range ns {
		if len(labels[n.Name]) == 0 {
			continue
		}
		via := ""
		if n.Via != "" {
			via = labels[n.Via][0]
		}
		for i, p := range groups[n.Name] {
			name := labels[n.Name][i]
			names = append(names, name)
			*count = len(names)
			switch format {
			case "surge":
				v := p["value"].(string)
				line, err := quoteSurge(v)
				if err != nil {
					return err
				}
				fmt.Fprintf(&surge, "%s = %s", name, line)
				if via != "" {
					fmt.Fprintf(&surge, ", underlying-proxy=%s", via)
				}
				fmt.Fprintf(&surge, ", category=%s\n", n.Name)
			case "egern":
				for _, body := range p {
					opts := body.(row)
					opts["name"] = name
					if via != "" {
						opts["prev_hop"] = via
					}
				}
			case "mihomo":
				p["name"] = name
				if via != "" {
					p["dialer-proxy"] = via
				}
			case "singbox":
				p["tag"] = name
				if via != "" {
					p["detour"] = via
				}
			}
			proxies = append(proxies, p)
		}
	}
	switch format {
	case "surge":
		if len(names) > 0 {
			fmt.Fprintf(&surge, "[Proxy Group]\nFleet = select, %s\n[Rule]\nFINAL,Fleet\n", strings.Join(names, ", "))
		}
		return write("surge.conf", []byte(surge.String()), nil)
	case "egern":
		doc := row{"proxies": proxies}
		if len(names) > 0 {
			doc["policy_groups"] = []row{{"select": row{"name": "Fleet", "policies": names}}}
			doc["rules"] = []row{{"default": row{"policy": "Fleet"}}}
		}
		b, e := yaml.Marshal(doc)
		return write("egern.yaml", b, e)
	case "mihomo":
		doc := row{"proxies": proxies}
		if len(names) > 0 {
			doc["proxy-groups"] = []row{{"name": "Fleet", "type": "select", "proxies": names}}
			doc["rules"] = []string{"MATCH,Fleet"}
		}
		b, e := yaml.Marshal(doc)
		return write("mihomo.yaml", b, e)
	default:
		if len(names) > 0 {
			proxies = append([]row{{"type": "selector", "tag": "Fleet", "outbounds": names}}, proxies...)
		}
		b, e := json.MarshalIndent(row{"outbounds": proxies}, "", "  ")
		return write("sing-box.json", b, e)
	}
}
func egernProxy(name, v string) row {
	a := strings.Split(v, ", ")
	if len(a) < 5 {
		return nil
	}
	port, e := strconv.Atoi(a[2])
	if e != nil || port < 1 || port > 65535 {
		return nil
	}
	p := row{"name": name, "server": a[1], "port": port}
	params := map[string]string{}
	for _, s := range a[3:] {
		k, v, _ := strings.Cut(s, "=")
		if strings.HasPrefix(v, "\"") {
			v, _ = strconv.Unquote(v)
		}
		params[k] = v
	}
	switch a[0] {
	case "snell":
		ver, _ := strconv.Atoi(params["version"])
		if ver < 1 || ver > 6 || params["psk"] == "" {
			return nil
		}
		if mode := params["mode"]; ver == 6 && mode != "" {
			switch mode {
			case "default", "unshaped", "unsafe-raw":
				p["mode"] = mode
			default:
				return nil
			}
		}
		for _, k := range []string{"reuse", "tfo"} {
			if v := params[k]; v == "true" || v == "false" {
				p[k] = v == "true"
			}
		}
		p["psk"] = params["psk"]
		p["version"] = ver
		return row{"snell": p}
	case "ss":
		p["method"] = params["encrypt-method"]
		p["password"] = params["password"]
		return row{"shadowsocks": p}
	}
	return nil
}

// Generated names contain only safe ASCII. Quote individual Surge option
// values (never the entire assignment) and reject additional directives.
func quoteSurge(v string) (string, error) {
	a := strings.Split(v, ", ")
	invalid := errors.New("invalid Surge options")
	if len(a) < 5 || a[0] != "ss" && a[0] != "snell" || strings.ContainsAny(a[1], " ,#;\"") {
		return "", invalid
	}
	port, e := strconv.ParseUint(a[2], 10, 16)
	if e != nil || port == 0 {
		return "", invalid
	}
	for i := 3; i < len(a); i++ {
		k, value, ok := strings.Cut(a[i], "=")
		if !ok || strings.Contains(value, ",") {
			return "", invalid
		}
		switch k {
		case "psk", "password", "version", "mode", "reuse", "encrypt-method", "udp-relay", "tfo":
		default:
			return "", invalid
		}
		if strings.HasPrefix(value, "\"") {
			value, e = strconv.Unquote(value)
			if e != nil || strings.ContainsAny(value, "\n\r\x00") {
				return "", invalid
			}
		}
		if strings.ContainsAny(value, " #;\t\"\\") {
			value = strconv.Quote(value)
		}
		a[i] = k + "=" + value
	}
	return strings.Join(a, ", "), nil
}
