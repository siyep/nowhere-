package xray

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"time"
)

// DestinationReport deliberately excludes addresses, hostnames and raw errors.
type DestinationReport struct {
	Port      int   `json:"listener"`
	Alternate bool  `json:"alternate"`
	TLS13     bool  `json:"tls13"`
	H2        bool  `json:"h2"`
	Valid     bool  `json:"certificate_valid"`
	HTTP      int   `json:"http_status"`
	Redirect  bool  `json:"redirect"`
	Millis    int64 `json:"handshake_ms"`
}

func probeDestination(ctx context.Context, addr, sni string, roots *x509.CertPool) (d DestinationReport, h http.Header) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	tr := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: sni, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+addr+"/", nil)
	if e != nil {
		return
	}
	req.Host = sni
	// Tracing callbacks may finish after cancellation. Never mutate the returned report there.
	handshake := make(chan DestinationReport, 1)
	var start time.Time
	trace := &httptrace.ClientTrace{TLSHandshakeStart: func() { start = time.Now() }, TLSHandshakeDone: func(cs tls.ConnectionState, e error) {
		var result DestinationReport
		result.Millis = time.Since(start).Milliseconds()
		result.TLS13 = cs.Version == tls.VersionTLS13
		result.Valid = e == nil && len(cs.VerifiedChains) > 0
		result.H2 = cs.NegotiatedProtocol == "h2"
		select {
		case handshake <- result:
		default:
		}
	}}
	resp, e := tr.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	select {
	case d = <-handshake:
	default:
	}
	if e == nil {
		resp.Body.Close()
		d.HTTP = resp.StatusCode
		d.Redirect = d.HTTP >= 300 && d.HTTP < 400 && resp.Header.Get("Location") != ""
		h = resp.Header
	}
	return
}
func Destinations(ctx context.Context, alternates bool) []DestinationReport {
	nodes, _ := loadNodes()
	var result []DestinationReport
	left := 3
	for _, n := range nodes {
		if n.settings["N_PBK"] == "" {
			continue
		}
		data, e := os.ReadFile(fragmentPath(n.tag))
		if e != nil {
			continue
		}
		var doc struct {
			Inbounds []struct {
				Port           int
				StreamSettings struct {
					RealitySettings struct {
						Target, Dest string
						ServerNames  []string
					}
				}
			}
		}
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		for _, in := range doc.Inbounds {
			r := in.StreamSettings.RealitySettings
			if len(r.ServerNames) == 0 {
				continue
			}
			if r.Target == "" {
				r.Target = r.Dest
			}
			host, p, e := net.SplitHostPort(r.Target)
			if e != nil {
				continue
			}
			check := func(addr string, alt bool) {
				d, _ := probeDestination(ctx, addr, r.ServerNames[0], nil)
				d.Port, d.Alternate = in.Port, alt
				result = append(result, d)
			}
			check(r.Target, false)
			if !alternates || left == 0 || net.ParseIP(host) != nil {
				continue
			}
			ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			for _, ip := range ips {
				if left == 0 {
					break
				}
				if ip.IsPrivate() || !ip.IsGlobalUnicast() {
					continue
				}
				select {
				case <-ctx.Done():
					return result
				case <-time.After(time.Second):
				}
				left--
				check(net.JoinHostPort(ip.String(), p), true)
			}
		}
	}
	return result
}
