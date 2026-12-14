package acme

import (
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
)

const MinimumReuseValidity = 15 * 24 * time.Hour

// ManagedCertificate returns the issuer's source paths for a domain.
func ManagedCertificate(method, domain string) Certificate {
	if !config.IsValidDomain(domain) {
		return Certificate{}
	}
	var dir string
	switch method {
	case "letsencrypt-http", "cloudflare-dns":
		dir = "/etc/letsencrypt/live/" + domain
	case "letsencrypt-dns", "acmesh-dns":
		dir = nowDir + "/certs/" + domain
	default:
		return Certificate{}
	}
	return Certificate{Chain: dir + "/fullchain.pem", Key: dir + "/privkey.pem"}
}

// RemainingValidity requires a matching SAN, private key and start time.
// A matching expired certificate has a negative remaining lifetime.
func (c Certificate) RemainingValidity(domain string, now time.Time) (time.Duration, bool) {
	leaf, err := cert.ParseLeafCert(c.Chain)
	if err != nil || leaf.NotBefore.After(now) || leaf.VerifyHostname(domain) != nil || cert.KeyMatches(c.Chain, c.Key) != nil {
		return 0, false
	}
	return leaf.NotAfter.Sub(now), true
}

// CertbotMethod returns the configured authenticator if Adam supports it.
func CertbotMethod(domain string) string {
	if !config.IsValidDomain(domain) {
		return ""
	}
	return renewalMethod("/etc/letsencrypt/renewal", domain)
}
func renewalMethod(dir, domain string) string {
	settings, _ := config.ReadINI(filepath.Join(dir, domain+".conf"))
	switch settings["authenticator"] {
	case "standalone":
		return "letsencrypt-http"
	case "dns-cloudflare":
		return "cloudflare-dns"
	default:
		return ""
	}
}

// Reusable searches other Certbot lineages without changing the requested host.
func Reusable(method, domain, zone string) Certificate {
	exact := ManagedCertificate(method, domain)
	if !UsesCertbot(method) || exact.Chain == "" {
		return exact
	}
	return findLineage("/etc/letsencrypt/live", exact, domain, zone, method)
}
func findLineage(dir string, exact Certificate, domain, zone, method string) Certificate {
	now := time.Now()
	candidates := []Certificate{exact}
	dirs, _ := os.ReadDir(dir)
	for _, d := range dirs {
		if !d.IsDir() || !config.IsValidDomain(d.Name()) {
			continue
		}
		p := filepath.Join(dir, d.Name())
		candidates = append(candidates, Certificate{filepath.Join(p, "fullchain.pem"), filepath.Join(p, "privkey.pem")})
	}
	for _, c := range candidates {
		lineage := filepath.Base(filepath.Dir(c.Chain))
		if renewalMethod(filepath.Join(filepath.Dir(dir), "renewal"), lineage) != method {
			continue
		}
		if left, ok := c.RemainingValidity(domain, now); !ok || left < MinimumReuseValidity {
			continue
		}
		if zone != "" {
			leaf, e := cert.ParseLeafCert(c.Chain)
			if e != nil || !slices.Contains(leaf.DNSNames, "*."+zone) || leaf.VerifyHostname(zone) != nil {
				continue
			}
		}
		return c
	}
	if zone != "" || renewalMethod(filepath.Join(filepath.Dir(dir), "renewal"), domain) != method {
		return Certificate{}
	}
	return exact
}
func Lineage(domain, chain string) string {
	dir := filepath.Dir(chain)
	if filepath.Dir(dir) == "/etc/letsencrypt/live" && config.IsValidDomain(filepath.Base(dir)) {
		return filepath.Base(dir)
	}
	return domain
}
