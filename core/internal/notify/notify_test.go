package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

type fake struct{ events []Event }

func (f *fake) Send(_ context.Context, c ChannelConfig, e Event) error {
	if c.Kind == "bad" {
		return errors.New("secret=token")
	}
	f.events = append(f.events, e)
	return nil
}
func TestDispatch(t *testing.T) {
	p := t.TempDir() + "/state"
	s := new(fake)
	c := Config{Node: "one", Channels: []ChannelConfig{{Kind: "bad"}, {Kind: "ok"}}}
	e := Event{Type: "failure", Fingerprint: "acme:example.org", Severity: Critical}
	send := func() error { return Dispatch(t.Context(), c, p, s, e) }
	for range 2 {
		if err := send(); err != nil {
			t.Fatal(err)
		}
	}
	if st, err := os.Stat(p); err != nil || st.Mode() != 0600 || len(s.events) != 1 {
		t.Fatal(err)
	}
	e.Recovery = true
	if send() != nil || len(s.events) != 2 || s.events[1].Suppressed != 1 {
		t.Fatal(s.events)
	}
	e.Recovery = false
	e.Type = "test"
	for range 2 {
		if send() != nil {
			t.Fatal("test")
		}
	}
	if len(s.events) != 4 {
		t.Fatal(s.events)
	}
	for _, v := range []string{"-----BEGIN PRIVATE KEY", "foo:psk=x", "password=abc", "secret=xyz"} {
		e.Fingerprint = v
		if send() == nil {
			t.Fatal("secret")
		}
	}
	e.Fingerprint = "ok"
	e.NodeID = "1.2.3.4"
	if send() == nil {
		t.Fatal("IP")
	}
	e.NodeID = "one"
	c.Channels = c.Channels[:1]
	if send() != delivery {
		t.Fatal("unsafe error")
	}
	os.Chmod(p, 0644)
	if _, err := Load(p); err == nil {
		t.Fatal("permissions")
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestChannels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || !strings.Contains(string(b), "sample") {
			t.Error("payload")
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	h := HTTP{&http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("timeout")
		}
		r.URL = u
		return http.DefaultTransport.RoundTrip(r)
	})}}
	for _, k := range []string{"telegram", "bark", "ntfy", "webhook"} {
		c := ChannelConfig{Kind: k, URL: srv.URL}
		if h.Send(t.Context(), c, Event{Type: "sample"}) != nil {
			t.Fatal(k)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if h.Send(ctx, c, Event{}) == nil {
			t.Fatal("timeout")
		}
	}
}

func TestForcedDelivery(t *testing.T) {
	sender := new(fake)
	c := Config{Node: "edge", Channels: []ChannelConfig{{Kind: "ok"}}}
	p := t.TempDir() + "/state"
	e := Event{Type: "canary", Severity: Critical, Fingerprint: "realm:rollback_failed"}
	for _, force := range []bool{false, true, true, false} {
		e.Force = force
		if err := Dispatch(t.Context(), c, p, sender, e); err != nil {
			t.Fatal(err)
		}
	}
	if len(sender.events) != 3 {
		t.Fatal(sender.events)
	}
}
