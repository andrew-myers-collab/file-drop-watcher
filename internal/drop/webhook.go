package drop

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DefaultWebhookTimeout is the webhook timeout when Webhook.Timeout is zero.
const DefaultWebhookTimeout = 5 * time.Second

// Webhook sends one JSON alert after a pass that quarantines a file.
type Webhook struct {
	URL     string        // http or https
	Timeout time.Duration // zero means DefaultWebhookTimeout
	Secret  string        // when set, signs the body in X-Signature-256
}

type webhookFailure struct {
	File    string `json:"file"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

type webhookBody struct {
	Time        string           `json:"time"`
	Dir         string           `json:"dir"`
	Scanned     int              `json:"scanned"`
	Accepted    int              `json:"accepted"`
	Quarantined int              `json:"quarantined"`
	Skipped     int              `json:"skipped"`
	Failures    []webhookFailure `json:"failures"`
}

// send posts the pass result. It returns an error for a transport error or a non-2xx answer.
func (w *Webhook) send(stamp, dir string, sum Summary, fails []webhookFailure) error {
	body, err := json.Marshal(webhookBody{stamp, dir, sum.Scanned, sum.Accepted, sum.Quarantined, sum.Skipped, fails})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write(body)
		req.Header.Set("X-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = DefaultWebhookTimeout
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		// Drop the URL from the message; it can hold a token.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // let the connection be reused
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("server answered %s", resp.Status)
	}
	return nil
}
