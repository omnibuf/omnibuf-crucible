package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Notifier dispatches alerts to WEBHOOK_URL and/or NTFY_URL when a brand-new
// unique finding fingerprint is saved.
type Notifier struct {
	WebhookURL   string
	NtfyURL      string
	NtfyTopic    string
	NtfyToken    string
	NtfyClickURL string
	Client       *http.Client
}

// NewNotifier creates a webhook notifier from URL configuration.
func NewNotifier(webhookURL, ntfyURL, ntfyTopic string) *Notifier {
	if webhookURL == "" && ntfyURL == "" {
		return nil
	}
	if ntfyTopic == "" {
		ntfyTopic = "omnibuf-crucible"
	}
	return &Notifier{
		WebhookURL: strings.TrimSpace(webhookURL),
		NtfyURL:    strings.TrimRight(strings.TrimSpace(ntfyURL), "/"),
		NtfyTopic:  strings.TrimSpace(ntfyTopic),
		Client:     &http.Client{Timeout: 8 * time.Second},
	}
}

// Notify sends a concise alert summarizing the newly triaged finding.
func (n *Notifier) Notify(m *Manifest) {
	if n == nil || m == nil {
		return
	}
	summary := fmt.Sprintf("[Crucible] New %s (%s) on %s [%s]: %s (%dB minimized)",
		m.Kind, m.Fingerprint, m.Tier, m.MessageType, m.Detail, m.MinimizedBytes)

	if n.WebhookURL != "" {
		payload := map[string]any{
			"text":        summary,
			"content":     summary,
			"fingerprint": m.Fingerprint,
			"kind":        m.Kind,
			"tier":        m.Tier,
			"detail":      m.Detail,
			"input_hex":   m.InputHex,
		}
		if raw, err := json.Marshal(payload); err == nil {
			req, err := http.NewRequest(http.MethodPost, n.WebhookURL, bytes.NewReader(raw))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				resp, err := n.Client.Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}

	if n.NtfyURL != "" {
		target := n.NtfyURL
		if !strings.HasSuffix(target, "/"+n.NtfyTopic) && n.NtfyTopic != "" && strings.Count(target, "/") < 3 {
			target = target + "/" + n.NtfyTopic
		}
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(summary))
		if err == nil {
			priority := "high"
			if m.Kind == "crash" || m.Kind == "timeout" || m.Kind == "runtime_error" {
				priority = "urgent"
			}
			req.Header.Set("Title", fmt.Sprintf("OmniBuf Crucible: %s (%s)", m.Kind, m.Fingerprint))
			req.Header.Set("Priority", priority)
			req.Header.Set("Tags", "bug,rotating_light")
			if n.NtfyToken != "" {
				req.Header.Set("Authorization", "Bearer "+n.NtfyToken)
			}
			if n.NtfyClickURL != "" {
				req.Header.Set("Click", n.NtfyClickURL)
			}
			resp, err := n.Client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}
	}
}
