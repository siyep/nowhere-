package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type HTTP struct{ Client *http.Client }

var delivery = errors.New("alert delivery failed")

func (h HTTP) Send(ctx context.Context, c ChannelConfig, e Event) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dest := c.URL
	b, _ := json.Marshal(e)
	switch c.Kind {
	case "telegram":
		dest = "https://api.telegram.org/bot" + c.Token + "/sendMessage"
		b, _ = json.Marshal(map[string]string{"chat_id": c.Chat, "text": string(b)})
	case "bark":
		b, _ = json.Marshal(map[string]string{"title": e.Type, "body": string(b)})
	case "ntfy", "webhook":
	default:
		return invalid
	}
	req, err := http.NewRequestWithContext(ctx, "POST", dest, bytes.NewReader(b))
	if err != nil {
		return delivery
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Kind == "ntfy" {
		req.Header.Set("Content-Type", "text/plain")
	}
	if c.Token != "" && c.Kind != "telegram" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	client := http.Client{}
	if h.Client != nil {
		client = *h.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return delivery
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return delivery
	}
	return nil
}
