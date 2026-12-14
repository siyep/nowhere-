package xray

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDestination(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", 302) }))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	d, _ := probeDestination(t.Context(), s.Listener.Addr().String(), "example.com", roots)
	if !d.Valid || !d.Redirect || !d.H2 || !d.TLS13 || d.HTTP != 302 {
		t.Fatal(d)
	}
	d, _ = probeDestination(t.Context(), s.Listener.Addr().String(), "bad.invalid", roots)
	if d.Valid || d.HTTP != 0 {
		t.Fatal(d)
	}
}
