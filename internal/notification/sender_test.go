package notification

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrevoSenderSendsViaHTTPSAPI(t *testing.T) {
	var gotPath, gotKey string
	var payload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("api-key")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"messageId":"<test@example.com>"}`))
	}))
	defer srv.Close()

	s := BrevoSender{APIKey: "xkeysib-test", BaseURL: srv.URL + "/v3/smtp/email"}
	err := s.Send(context.Background(), "PaySplit <no-reply@example.com>", "user@example.com", "Verify", "token: abc")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v3/smtp/email" || gotKey != "xkeysib-test" {
		t.Fatalf("path=%q api-key=%q", gotPath, gotKey)
	}
	sender, _ := payload["sender"].(map[string]any)
	if sender["email"] != "no-reply@example.com" || sender["name"] != "PaySplit" {
		t.Fatalf("sender = %+v, want parsed name+email", sender)
	}
	to, _ := payload["to"].([]any)
	if len(to) != 1 || to[0].(map[string]any)["email"] != "user@example.com" {
		t.Fatalf("to = %+v", payload["to"])
	}
	if payload["subject"] != "Verify" || payload["textContent"] != "token: abc" {
		t.Fatalf("subject/textContent = %+v", payload)
	}
}

func TestBrevoSenderBareFromAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"bad key"}`))
	}))
	defer srv.Close()

	if err := (BrevoSender{}).Send(context.Background(), "a@b.com", "c@d.com", "s", "b"); !errors.Is(err, ErrNoSender) {
		t.Fatalf("empty key: err=%v, want ErrNoSender", err)
	}
	s := BrevoSender{APIKey: "k", BaseURL: srv.URL}
	err := s.Send(context.Background(), "no-reply@example.com", "user@example.com", "s", "b")
	if err == nil || !strings.Contains(err.Error(), "brevo status 401") {
		t.Fatalf("err=%v, want brevo status 401", err)
	}
}
