package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// Sender delivers one email.
type Sender interface {
	Send(ctx context.Context, from, to, subject, body string) error
}

// defaultSecureClient is the Phase 17 outbound email client: bounded
// timeout and no redirect following (credentials must never be
// forwarded to a redirect destination).
var defaultSecureClient = &http.Client{
	Timeout: 15 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// LogSender records email metadata without the body (which can contain
// one-time tokens). Development email inspection should use Mailpit/SMTP.
type LogSender struct{ Logger *slog.Logger }

// Send implements Sender.
func (l LogSender) Send(_ context.Context, from, to, subject, _ string) error {
	l.Logger.Info("email_not_sent_dev_mode", "from", from, "to", to, "subject", subject,
		"hint", "set EMAIL_PROVIDER=smtp with Mailpit to inspect email locally")
	return nil
}

// SMTPSender delivers via a plain SMTP relay with STARTTLS when available.
type SMTPSender struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
}

// Send implements Sender.
func (s SMTPSender) Send(ctx context.Context, from, to, subject, body string) error {
	if s.Host == "" {
		return ErrNoSender
	}
	addr := net.JoinHostPort(s.Host, fmt.Sprint(s.Port))
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(fromAddress(from)); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	msg := buildMessage(from, to, subject, body)
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return c.Quit()
}

// ResendSender delivers through the Resend HTTP API (free tier friendly).
type ResendSender struct {
	APIKey string
	From   string
	Client *http.Client
}

// Send implements Sender.
func (r ResendSender) Send(ctx context.Context, from, to, subject, body string) error {
	if r.APIKey == "" {
		return ErrNoSender
	}
	client := r.Client
	if client == nil {
		client = defaultSecureClient
	}
	payload, err := json.Marshal(map[string]any{
		"from": from, "to": []string{to}, "subject": subject, "text": body,
	})
	if err != nil {
		return fmt.Errorf("resend encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.resend.com/emails", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("resend request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+r.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("resend send: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("resend status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// BrevoSender delivers through the Brevo HTTP API (v3). This is the
// free-tier-safe Brevo route: unlike Brevo SMTP relay (ports 25/465/587,
// blocked on Render free), it uses HTTPS on port 443.
type BrevoSender struct {
	APIKey  string
	From    string
	Client  *http.Client
	BaseURL string // override for tests; defaults to the Brevo v3 endpoint
}

// Send implements Sender.
func (r BrevoSender) Send(ctx context.Context, from, to, subject, body string) error {
	if r.APIKey == "" {
		return ErrNoSender
	}
	client := r.Client
	if client == nil {
		client = defaultSecureClient
	}
	endpoint := r.BaseURL
	if endpoint == "" {
		endpoint = "https://api.brevo.com/v3/smtp/email"
	}
	name, email := parseFromAddress(from)
	sender := map[string]any{"email": email}
	if name != "" {
		sender["name"] = name
	}
	payload, err := json.Marshal(map[string]any{
		"sender":      sender,
		"to":          []map[string]any{{"email": to}},
		"subject":     subject,
		"textContent": body,
	})
	if err != nil {
		return fmt.Errorf("brevo encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("brevo request: %w", err)
	}
	req.Header.Set("api-key", r.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("brevo send: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("brevo status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// parseFromAddress splits "Name <addr@host>" (or a bare address) into
// display name and bare email address for providers that need them apart.
func parseFromAddress(from string) (name, email string) {
	from = strings.TrimSpace(from)
	if i := strings.Index(from, "<"); i >= 0 {
		if j := strings.Index(from[i:], ">"); j >= 0 {
			email = strings.TrimSpace(from[i+1 : i+j])
			name = strings.Trim(strings.TrimSpace(from[:i]), `"`)
			return name, email
		}
	}
	return "", from
}

func fromAddress(from string) string {
	if i := strings.Index(from, "<"); i >= 0 {
		return strings.Trim(from[i:], "<> ")
	}
	return from
}

func buildMessage(from, to, subject, body string) string {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}
