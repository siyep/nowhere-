// Package xhttp keeps Xray and Mihomo transport limits in sync.
package xhttp

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type XMux struct {
	MaxConcurrency   int `json:"maxConcurrency"`
	MaxConnections   int `json:"maxConnections"`
	CMaxReuseTimes   int `json:"cMaxReuseTimes"`
	HMaxRequestTimes int `json:"hMaxRequestTimes"`
	HMaxReusableSecs int `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int `json:"hKeepAlivePeriod"`
}

type Profile struct {
	PostBytes  int  `json:"scMaxEachPostBytes"`
	IntervalMS int  `json:"scMinPostsIntervalMs"`
	StreamSecs int  `json:"scStreamUpServerSecs"`
	XMux       XMux `json:"xmux"`
}

// Parse overlays explicit settings on conservative HTTP/2 defaults. Cap POST
// size at Xray's stock inbound limit so old servers can accept these clients.
func Parse(raw string) (Profile, error) {
	p := Profile{PostBytes: 1000000, IntervalMS: 20, StreamSecs: 30,
		XMux: XMux{MaxConnections: 3, HMaxRequestTimes: 800, HMaxReusableSecs: 2400, HKeepAlivePeriod: 30}}
	if raw != "" {
		d := json.NewDecoder(strings.NewReader(raw))
		d.DisallowUnknownFields()
		if !strings.HasPrefix(strings.TrimSpace(raw), "{") || !json.Valid([]byte(raw)) {
			return p, fmt.Errorf("expected an XHTTP settings object")
		}
		if err := d.Decode(&p); err != nil {
			return p, fmt.Errorf("invalid XHTTP settings: %w", err)
		}
	}
	m := p.XMux
	if p.PostBytes < 16384 || p.PostBytes > 1000000 || p.IntervalMS < 1 || p.IntervalMS > 1000 || p.StreamSecs < 1 || p.StreamSecs > 600 {
		return p, fmt.Errorf("XHTTP requires 16384–1000000 bytes per POST, 1–1000 ms interval and 1–600 s stream keepalive")
	}
	if (m.MaxConcurrency > 0) == (m.MaxConnections > 0) || m.MaxConcurrency < 0 || m.MaxConcurrency > 1024 || m.MaxConnections < 0 || m.MaxConnections > 64 {
		return p, fmt.Errorf("set either maxConcurrency (1–1024) or maxConnections (1–64), with the other set to 0")
	}
	if m.CMaxReuseTimes < 0 || m.CMaxReuseTimes > 1000000 || m.HMaxRequestTimes < 1 || m.HMaxRequestTimes > 1000000 || m.HMaxReusableSecs < 1 || m.HMaxReusableSecs > 86400 || m.HKeepAlivePeriod < 0 || m.HKeepAlivePeriod > 3600 {
		return p, fmt.Errorf("invalid XHTTP xmux reuse or keepalive limit")
	}
	return p, nil
}

func (p Profile) Server(padding string) map[string]any {
	return map[string]any{"xPaddingBytes": padding, "scMaxEachPostBytes": p.PostBytes, "scStreamUpServerSecs": p.StreamSecs}
}

func (p Profile) Client(padding string) map[string]any {
	return map[string]any{"xPaddingBytes": padding, "scMaxEachPostBytes": p.PostBytes, "scMinPostsIntervalMs": p.IntervalMS, "xmux": p.XMux}
}

func ValidUpload(host, domain string) bool {
	return config.IsValidDomain(domain) && config.IsSafeHost(host) && !strings.EqualFold(strings.TrimSuffix(host, "."), domain)
}

func ValidSplit(v map[string]string) bool {
	port, err := strconv.Atoi(v["N_CPORT"])
	return err == nil && port > 0 && port <= 65535 && (v["N_TYPE"] == "xhttp-cdn" || v["N_TYPE"] == "xhttp-tls") && v["N_ORIGIN"] != "plain" && ValidUpload(v["N_UPLOAD_HOST"], v["N_DOMAIN"])
}

// LinkExtra derives both paths from the current node, including after rotation.
func LinkExtra(v map[string]string) (map[string]any, error) {
	padding := v["N_XPAD"]
	if v["N_XHTTP_TUNING"] == "" && v["N_UPLOAD_HOST"] == "" {
		return map[string]any{"xPaddingBytes": padding}, nil
	}
	p, err := Parse(v["N_XHTTP_TUNING"])
	if err != nil {
		return nil, err
	}
	settings := p.Client(padding)
	if v["N_UPLOAD_HOST"] != "" {
		domain := v["N_DOMAIN"]
		port, _ := strconv.Atoi(v["N_CPORT"])
		settings["downloadSettings"] = map[string]any{
			"address": domain, "port": port, "network": "xhttp", "security": "tls",
			"tlsSettings":   map[string]any{"serverName": domain, "alpn": []string{"h2"}, "fingerprint": v["N_FP"]},
			"xhttpSettings": map[string]any{"host": domain, "path": v["N_PATH"], "extra": map[string]any{"xPaddingBytes": padding, "xmux": p.XMux}},
		}
	}
	return settings, nil
}
