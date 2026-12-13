package tuning

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/siyep/nowhere-/core/internal/netdl"
)

func TestXanmodIndexUpdateScope(t *testing.T) {
	want := []string{"update", "-qq",
		"-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/xanmod-release.list",
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0",
		"-o", "APT::Update::Error-Mode=any",
	}
	if got := xanmodIndexArgs(); !slices.Equal(got, want) {
		t.Fatalf("XanMod must refresh only its own index and fail on index errors: %q", got)
	}
}

func TestXanmodKeyRedirect(t *testing.T) {
	for _, tc := range []struct{ name, location, wantErr string }{
		{"cross-host", "https://keys.example.test/archive.gpg", ""},
		{"downgrade", "http://keys.example.test/archive.gpg", "requires an HTTPS URL"},
		{"credentials", "https://user@keys.example.test/archive.gpg", "without user information"},
		{"loop", "https://gitlab.com/afrd.gpg", "too many redirects"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Host + r.URL.Path {
				case "gitlab.com/afrd.gpg", "deb.xanmod.org/dists/releases/InRelease":
					http.Redirect(w, r, tc.location, http.StatusFound)
				case "keys.example.test/archive.gpg":
					io.WriteString(w, "key data")
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			// Keep the real request URLs and redirect checks but dial only the test server.
			original := http.DefaultTransport
			defer func() { http.DefaultTransport = original }()
			dialer := tls.Dialer{Config: server.Client().Transport.(*http.Transport).TLSClientConfig}
			http.DefaultTransport = &http.Transport{DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, server.Listener.Addr().String())
			}}
			key, err := readXanmodKey(t.Context())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil || string(key) != "key data" {
				t.Fatalf("key = %q, error = %v", key, err)
			}
			_, err = netdl.New().SameOrigin().Head(t.Context(), "https://deb.xanmod.org/dists/releases/InRelease")
			if err == nil || !strings.Contains(err.Error(), "download redirect changed origin") {
				t.Fatalf("repository redirect: %v", err)
			}
		})
	}
}
