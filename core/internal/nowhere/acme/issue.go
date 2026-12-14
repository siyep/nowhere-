package acme

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Certificate struct {
	Chain string
	Key   string
}

// Issue obtains and verifies a certificate through the preconfigured external issuer.
func Issue(ctx context.Context, control service.Controller, method, domain, email string) (Certificate, error) {
	return IssueWithDNS(ctx, control, method, domain, email, DNSOptions{})
}

var dnsPlugin = regexp.MustCompile(`^dns_[a-zA-Z0-9_]+$`)

// IssueWithDNS can commission a new acme.sh DNS certificate using the configured plugin.
func IssueWithDNS(ctx context.Context, control service.Controller, method, domain, email string, dns DNSOptions) (Certificate, error) {
	return issueWithDNS(ctx, control, method, domain, email, dns, false)
}

// ReissueWithDNS replaces a matching certificate approaching expiry.
func ReissueWithDNS(ctx context.Context, control service.Controller, method, domain, email string, dns DNSOptions) (Certificate, error) {
	return issueWithDNS(ctx, control, method, domain, email, dns, true)
}

func issueWithDNS(ctx context.Context, control service.Controller, method, domain, email string, dns DNSOptions, force bool) (Certificate, error) {
	if !config.IsValidDomain(domain) || !config.IsValidEmail(email) {
		return Certificate{}, fmt.Errorf("a valid certificate domain and email are required")
	}
	result := ManagedCertificate(method, domain)
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--email", email, "--cert-name", domain, "-d", domain}
	if zone := dns.Wildcard; zone != "" {
		_, parent, _ := strings.Cut(domain, ".")
		if method != "cloudflare-dns" || !config.IsValidDomain(zone) || domain != zone && parent != zone {
			return Certificate{}, fmt.Errorf("wildcard requires cloudflare-dns and the apex or a direct child")
		}
		// Do not replace a single-host lineage or change other nodes' renewal SANs.
		lineage := "adam-wildcard." + zone
		result = ManagedCertificate(method, lineage)
		if result.Chain == "" {
			return Certificate{}, fmt.Errorf("invalid wildcard lineage")
		}
		args = append(args[:len(args)-3], lineage, "-d", zone, "-d", "*."+zone)
	}
	if force {
		args = append(args, "--force-renewal")
	}
	var err error
	switch method {
	case "letsencrypt-http":
		args = append(args, "--standalone", "--preferred-challenges", "http")
		err = withHTTPPort(ctx, control, func() error { return control.Runner.Run(ctx, "certbot", args...) })
	case "cloudflare-dns":
		args = append(args, "--dns-cloudflare", "--dns-cloudflare-credentials", CloudflareCredentialsPath, "--dns-cloudflare-propagation-seconds", "30")
		err = dns.withCloudflare(ctx, func() error { return control.Runner.Run(ctx, "certbot", args...) })
	case "letsencrypt-dns", "acmesh-dns":
		if dns.Plugin == "" {
			err = renewDNS(ctx, control.Runner, domain, result.Chain, result.Key, force)
		} else {
			runner := control.Runner
			runner.Env = append(append([]string(nil), runner.Env...), dns.Environment...)
			err = issueDNS(ctx, runner, domain, email, dns.Plugin, result, force)
		}
	default:
		return Certificate{}, fmt.Errorf("unknown certificate method %q", method)
	}
	if err != nil {
		return Certificate{}, err
	}
	info, err := cert.ParseLeafCert(result.Chain)
	if err != nil {
		return Certificate{}, err
	}
	if zone := dns.Wildcard; zone != "" && (!slices.Contains(info.DNSNames, "*."+zone) || info.VerifyHostname(zone) != nil) {
		return Certificate{}, fmt.Errorf("missing requested wildcard or apex SAN")
	}
	now := time.Now()
	if now.Before(info.NotBefore) {
		return Certificate{}, fmt.Errorf("issued certificate is not valid yet (notBefore %s); check the system clock", info.NotBefore.Format(time.RFC3339))
	}
	if err := info.VerifyHostname(domain); err != nil || !now.Before(info.NotAfter) {
		return Certificate{}, fmt.Errorf("issued certificate cannot verify the domain or is outside its validity period")
	}
	if err := cert.KeyMatches(result.Chain, result.Key); err != nil {
		return Certificate{}, err
	}
	return result, nil
}

func issueDNS(ctx context.Context, runner execx.Runner, domain, email, plugin string, cert Certificate, force bool) error {
	if !dnsPlugin.MatchString(plugin) {
		return fmt.Errorf("invalid acme.sh DNS plugin")
	}
	home, program, err := AcmeInstalled()
	if err != nil {
		return err
	}
	args := []string{"--home", home, "--issue", "--server", "letsencrypt",
		"--accountemail", email, "--dns", plugin, "--keylength", "ec-256", "-d", domain}
	if force {
		args = append(args, "--force")
	}
	if err := runner.Run(ctx, program, args...); err != nil {
		if code, ok := execx.ExitCode(err); !ok || code != 2 {
			return err
		}
	}
	_, err = os.Stat(filepath.Join(home, domain+"_ecc"))
	return installDNS(ctx, runner, home, domain, cert.Chain, cert.Key, err == nil)
}
