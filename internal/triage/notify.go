package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	notifyBurstLimit  = 4
	notifyBurstWindow = 5 * time.Minute
)

// Notifier dispatches alerts to WEBHOOK_URL and/or NTFY_URL when a brand-new
// unique finding fingerprint is saved, with burst rate-limiting to prevent alert storms.
type Notifier struct {
	WebhookURL   string
	NtfyURL      string
	NtfyTopic    string
	NtfyToken    string
	NtfyClickURL string
	Client       *http.Client

	mu            sync.Mutex
	recentSent    []time.Time
	mutedNotified bool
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

// Notify sends a concise alert summarizing the newly triaged finding,
// applying a 4-per-5m burst cap so systemic outages cannot flood alerts.
func (n *Notifier) Notify(m *Manifest) {
	if n == nil || m == nil {
		return
	}
	now := time.Now()
	n.mu.Lock()
	cutoff := now.Add(-notifyBurstWindow)
	kept := n.recentSent[:0]
	for _, ts := range n.recentSent {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	n.recentSent = kept
	if len(n.recentSent) < notifyBurstLimit {
		n.mutedNotified = false
		n.recentSent = append(n.recentSent, now)
		n.mu.Unlock()
	} else if !n.mutedNotified {
		n.mutedNotified = true
		n.mu.Unlock()
		n.sendNtfy("OmniBuf Crucible: Alert Burst Muted",
			"More than 4 new findings fired in 5 minutes; muting additional alerts briefly. Open dashboard for the full list.",
			"default", "warning")
		return
	} else {
		n.mu.Unlock()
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
		priority := "high"
		if m.Kind == "crash" || m.Kind == "timeout" || m.Kind == "runtime_error" {
			priority = "urgent"
		}
		n.sendNtfy(fmt.Sprintf("OmniBuf Crucible: %s (%s)", m.Kind, m.Fingerprint), summary, priority, "bug,rotating_light")
	}
}

func (n *Notifier) sendNtfy(title, body, priority, tags string) {
	if n.NtfyURL == "" {
		return
	}
	target := n.NtfyURL
	if !strings.HasSuffix(target, "/"+n.NtfyTopic) && n.NtfyTopic != "" && strings.Count(target, "/") < 3 {
		target = target + "/" + n.NtfyTopic
	}
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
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
