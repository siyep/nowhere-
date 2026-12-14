package clientexport

import (
	"encoding/json"
	"strings"
)

// Raw strips only wrappers produced by the local renderers.
func Raw(format, data string) (string, error) {
	if format == "singbox" || format == "sing-box" {
		var doc struct {
			Outbounds json.RawMessage `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(data), &doc); err != nil {
			return "", err
		}
		return string(doc.Outbounds) + "\n", nil
	}
	var out strings.Builder
	for line := range strings.SplitSeq(data, "\n") {
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") || line == "[Proxy]" || line == "proxies:" || line == "proxies: []" {
			continue
		}
		if format != "surge" {
			line = strings.TrimPrefix(line, "  ")
		}
		out.WriteString(line + "\n")
	}
	return out.String(), nil
}
