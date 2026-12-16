package maintenance

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/notify"
)

func TestPortalCertificateAlerts(t *testing.T) {
	for _, tc := range []struct {
		mode, state string
		want        int
	}{
		{"1", "tls1-pin", 0},
		{"2", "runtime-missing", 1},
	} {
		t.Run(tc.state, func(t *testing.T) {
			dir := t.TempDir()
			env := map[string]string{"TLS_MODE_VALUE": tc.mode, "DOMAIN_VALUE": "portal.example.org", "CRT_RUNTIME_VALUE": filepath.Join(dir, "missing.pem")}
			if err := config.WriteSafeEnvAtomic(filepath.Join(dir, "nowhere.env"), env, 0700, 0600); err != nil {
				t.Fatal(err)
			}
			row, _, ok := cert.NowhereStatus(dir, time.Now())
			if !ok || row.Domain != "portal.example.org" || row.SyncState != tc.state {
				t.Fatalf("unexpected Portal status: %+v", row)
			}
			var sent []notify.Event
			emitCertificateAlerts(t.Context(), []cert.CertStatus{row}, func(_ context.Context, e notify.Event) error { sent = append(sent, e); return nil })
			if len(sent) != tc.want {
				t.Fatalf("got %d alerts, want %d", len(sent), tc.want)
			}
			for _, e := range sent {
				if e.Type != notify.EventCertExpiring || e.Recovery || e.Fingerprint != "acme:portal.example.org" {
					t.Fatalf("unexpected alert: %+v", e)
				}
			}
		})
	}
}
