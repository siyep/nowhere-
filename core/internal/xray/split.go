package xray

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/xhttp"
)

func (o NodeOptions) routeValues() map[string]string {
	v := map[string]string{"N_ROUTE": o.Route, "N_UP_ADDR": o.UploadHost, "N_DOWN_ADDR": o.DownloadHost, "N_DOWN_SNI": o.DownloadSNI, "N_DOWN_PORT": strconv.Itoa(o.DownloadListen)}
	if o.ClientPort != 0 {
		v["N_CPORT"] = strconv.Itoa(o.ClientPort)
	}
	if o.DownloadPort != 0 {
		v["N_DOWN_PUBLIC"] = strconv.Itoa(o.DownloadPort)
	}
	return v
}

func (o *NodeOptions) normalizeRoute() error {
	if o.Route == "" {
		if o.DownloadHost != "" || o.DownloadPort != 0 || o.DownloadListen != 0 || o.DownloadSNI != "" {
			return fmt.Errorf("download options require --route")
		}
		return nil
	}
	if !xhttp.ValidRoute(o.Route) || (o.Type != "xhttp-cdn" && o.Type != "xhttp-reality") {
		return fmt.Errorf("invalid XHTTP route or node type")
	}
	if !validPort(o.DownloadListen) || o.DownloadListen == o.Port {
		return fmt.Errorf("choose two distinct XHTTP listener ports")
	}
	if o.Origin != "" && o.Origin != "tls" {
		return fmt.Errorf("two-entry XHTTP requires TLS for CDN origins")
	}
	if o.Route == "reality-reality" {
		o.Type = "xhttp-reality"
		if o.Certificate != "" || o.Key != "" || o.Domain != "" {
			return fmt.Errorf("dual REALITY does not use a CDN certificate or domain")
		}
	} else {
		o.Type = "xhttp-cdn"
		o.Origin = "tls"
	}
	if strings.Contains(o.Route, "reality") {
		if !config.IsValidDomain(o.SNI) {
			return fmt.Errorf("a valid REALITY server name is required")
		}
		if o.Fingerprint == "" {
			o.Fingerprint = defaultFingerprint(true)
		}
	}
	v := o.routeValues()
	v["N_SNI"], v["N_DOMAIN"], v["N_PORT"] = o.SNI, o.Domain, strconv.Itoa(o.Port)
	_, _, err := xhttp.Endpoints(v)
	if err == nil {
		o.profile, err = xhttp.Parse(o.Tuning)
	}
	return err
}

type object = map[string]any

// Both RAW frontends fall back to one abstract socket. Only the inner
// inbound owns the VLESS user, XHTTP path and session table.
func splitFragment(ctx context.Context, n *node, o NodeOptions, inner object) ([]byte, error) {
	v := n.settings
	for k, value := range o.routeValues() {
		v[k] = value
	}
	inbounds := []any{inner}
	var reality object
	for i, leg := range strings.Split(o.Route, "-") {
		stream := object{"network": "raw"}
		if leg == "reality" {
			if reality == nil {
				var err error
				reality, err = newReality(ctx, v, o.SNI, o.MLDSA == "on", o.Credentials)
				if err != nil {
					return nil, err
				}
			}
			stream["security"], stream["realitySettings"] = "reality", reality
		}
		inbounds = append(inbounds, object{"tag": n.tag + []string{":up", ":down"}[i], "listen": o.Listen,
			"protocol": "vless", "settings": object{"clients": []any{}, "decryption": "none"}, "streamSettings": stream})
	}
	doc := object{"inbounds": inbounds}
	if err := syncSplit(*n, doc); err != nil {
		return nil, err
	}
	return formatted(doc)
}

func frontReality(inbounds []any) object {
	for _, item := range inbounds {
		in, _ := item.(object)
		stream, _ := in["streamSettings"].(object)
		if r, ok := stream["realitySettings"].(object); ok {
			return r
		}
	}
	return nil
}

func syncSplit(n node, doc object) error {
	v := n.settings
	up, down, err := xhttp.Endpoints(v)
	if err != nil {
		return err
	}
	rows, _ := doc["inbounds"].([]any)
	if len(rows) != 3 || v["N_UUID"] == "" {
		return fmt.Errorf("invalid split XHTTP topology for %s", n.tag)
	}
	inner, _ := rows[0].(object)
	stream, _ := inner["streamSettings"].(object)
	if stream["network"] != "xhttp" {
		return fmt.Errorf("missing shared XHTTP inbound")
	}
	// Abstract socket names are visible to other local users. Never embed the user ID.
	socket := fmt.Sprintf("@adam-xhttp-%x", sha256.Sum256([]byte(v["N_UUID"])))
	ports := [2]int{parsePort(v["N_PORT"]), parsePort(v["N_DOWN_PORT"])}
	if ports[0] == 0 || ports[1] == 0 || ports[0] == ports[1] {
		return fmt.Errorf("invalid split listeners")
	}
	x, ok := stream["xhttpSettings"].(object)
	if !ok || v["N_PATH"] == "" {
		return fmt.Errorf("missing shared XHTTP path")
	}
	x["path"] = v["N_PATH"]
	inner["listen"] = socket
	delete(inner, "port")
	r := frontReality(rows)
	for i, leg := range []xhttp.Endpoint{up, down} {
		in, _ := rows[i+1].(object)
		s, _ := in["streamSettings"].(object)
		settings, _ := in["settings"].(object)
		if s == nil || settings == nil {
			return fmt.Errorf("invalid XHTTP frontend")
		}
		in["port"] = ports[i]
		s["network"] = "raw"
		if !leg.Reality {
			s["security"], s["tlsSettings"] = "tls", nodeTLS(n.tag)
			delete(s, "realitySettings")
		}
		settings["fallbacks"] = []object{{"dest": socket}}
		if leg.Reality {
			if r == nil || r["privateKey"] == nil {
				return fmt.Errorf("missing REALITY private key")
			}
			rs := object{}
			for k, val := range r {
				rs[k] = val
			}
			rs["target"], rs["serverNames"] = net.JoinHostPort(leg.SNI, "443"), []string{leg.SNI}
			if leg.SNI == v["N_SNI"] {
				if all := v["N_SERVER_NAMES"]; all != "" {
					rs["serverNames"] = strings.Split(all, ",")
				}
				if dest := v["N_REALITY_TARGET"]; dest != "" {
					rs["target"] = dest
				}
			}
			rs["shortIds"] = strings.Split(v["N_SIDS"], ",")
			s["security"], s["realitySettings"] = "reality", rs
			delete(s, "tlsSettings")
		}
	}
	return nil
}
