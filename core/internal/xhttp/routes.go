package xhttp

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Endpoint struct {
	Address, SNI string
	Port         int
	Reality      bool
}

func ValidRoute(route string) bool {
	switch route {
	case "cdn-cdn", "cdn-reality", "reality-cdn", "reality-reality":
		return true
	}
	return false
}

// Endpoints resolves public addresses separately from the two local listeners.
// An omitted public REALITY port follows edits to its corresponding listener.
func Endpoints(v map[string]string) (Endpoint, Endpoint, error) {
	route := v["N_ROUTE"]
	var up, down Endpoint
	if !ValidRoute(route) {
		return up, down, fmt.Errorf("invalid XHTTP route %q", route)
	}
	up.Reality = strings.HasPrefix(route, "reality-")
	down.Reality = strings.HasSuffix(route, "-reality")
	up.Address, down.Address = v["N_UP_ADDR"], v["N_DOWN_ADDR"]
	public := [2]string{v["N_CPORT"], v["N_DOWN_PUBLIC"]}
	local := [2]string{v["N_PORT"], v["N_DOWN_PORT"]}
	for i, leg := range []*Endpoint{&up, &down} {
		raw := public[i]
		leg.SNI = v["N_DOMAIN"]
		if leg.Reality {
			leg.SNI = v["N_SNI"]
			if raw == "" {
				raw = local[i]
			}
		} else if raw == "" {
			raw = "443"
		}
		if i == 1 && v["N_DOWN_SNI"] != "" {
			leg.SNI = v["N_DOWN_SNI"]
		}
		if leg.Address == "" && !leg.Reality {
			leg.Address = leg.SNI
		}
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 || !config.IsSafeHost(leg.Address) || !config.IsValidDomain(leg.SNI) {
			return up, down, fmt.Errorf("invalid XHTTP endpoint %d", i+1)
		}
		leg.Address = strings.Trim(leg.Address, "[]")
		leg.Port = port
	}
	if strings.EqualFold(up.Address, down.Address) && up.Port == down.Port {
		return up, down, fmt.Errorf("choose distinct public XHTTP addresses or ports")
	}
	return up, down, nil
}

func (e Endpoint) Download(v map[string]string, p Profile) map[string]any {
	x := map[string]any{"host": e.SNI, "path": v["N_PATH"], "extra": map[string]any{"xPaddingBytes": v["N_XPAD"], "xmux": p.XMux}}
	settings := map[string]any{"serverName": e.SNI, "fingerprint": v["N_FP"]}
	stream := map[string]any{"address": e.Address, "port": e.Port, "network": "xhttp", "xhttpSettings": x}
	if e.Reality {
		settings["publicKey"], settings["shortId"], settings["spiderX"] = v["N_PBK"], v["N_SID"], v["N_SPX"]
		if v["N_PQV"] != "" {
			settings["mldsa65Verify"] = v["N_PQV"]
		}
		stream["security"], stream["realitySettings"] = "reality", settings
	} else {
		settings["alpn"] = []string{"h2"}
		stream["security"], stream["tlsSettings"] = "tls", settings
	}
	return stream
}
