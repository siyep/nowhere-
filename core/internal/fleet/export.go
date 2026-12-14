package fleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type row = map[string]any

func (ns Nodes) Export(dest string, r Remote) error {
	if err := ns.Validate(); err != nil {
		return err
	}
	if _, e := os.Lstat(dest); !os.IsNotExist(e) {
		return errors.New("choose a new export directory")
	}
	tmp, e := os.MkdirTemp(filepath.Dir(dest), ".fleet-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	for _, format := range []string{"surge", "mihomo", "singbox"} {
		groups := map[string][]row{}
		for _, n := range ns {
			data, e := r(n, nil, "export", "--format", format, "--raw")
			if e != nil {
				return e
			}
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
			groups[n.Name] = rows
		}
		if e := ns.render(tmp, format, groups); e != nil {
			return e
		}
	}
	return os.Rename(tmp, dest)
}
func (ns Nodes) render(dir, format string, groups map[string][]row) error {
	var proxies, egern []row
	var names, enames []string
	var surge strings.Builder
	surge.WriteString("[Proxy]\n")
	for _, n := range ns {
		via := ""
		if n.Via != "" {
			via = n.Via + "-1"
		}
		available := true
		for hop := n.Via; hop != ""; hop = ns[ns.Find(hop)].Via {
			if len(groups[hop]) == 0 {
				available = false
				break
			}
		}
		if !available {
			continue
		}
		for i, p := range groups[n.Name] {
			name := fmt.Sprintf("%s-%d", n.Name, i+1)
			names = append(names, name)
			switch format {
			case "surge":
				v := p["value"].(string)
				fmt.Fprintf(&surge, "%s = %s", name, v)
				if via != "" {
					fmt.Fprintf(&surge, ", underlying-proxy=%s", via)
				} else if proxy := egernProxy(name, v); proxy != nil {
					egern = append(egern, proxy)
					enames = append(enames, name)
				}
				surge.WriteString("\n")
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
	write := func(name string, b []byte, e error) error {
		if e != nil {
			return errors.New("cannot encode client profile")
		}
		return os.WriteFile(filepath.Join(dir, name), b, 0600)
	}
	switch format {
	case "surge":
		if len(names) > 0 {
			fmt.Fprintf(&surge, "[Proxy Group]\nFleet = select, %s\n[Rule]\nFINAL,Fleet\n", strings.Join(names, ", "))
		}
		if e := write("surge.conf", []byte(surge.String()), nil); e != nil {
			return e
		}
		doc := row{"proxies": egern}
		if len(enames) > 0 {
			doc["policy_groups"] = []row{{"select": row{"name": "Fleet", "policies": enames}}}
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
		params[k] = v
	}
	switch a[0] {
	case "snell":
		ver, _ := strconv.Atoi(params["version"])
		if ver < 1 || ver > 5 || params["psk"] == "" {
			return nil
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
