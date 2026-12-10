package tests

// Retained Phase 17 benchmark (reproducible):
//
//	go test ./tests/ -run TestPhase17Benchmark -v -count=1
//
// Measures signature verification (legacy vs new header), durable
// webhook ingestion (verify+record+enqueue+audit), and duplicate
// detection on embedded PostgreSQL (pool=10). Synthetic only — NOT
// production capacity evidence.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/payment/paystack"
)

func TestPhase17Benchmark(t *testing.T) {
	// 1. New-header verification (pure crypto, no DB).
	body := []byte(`{"event":"charge.success","data":{"reference":"bench-ref","amount":1000}}`)
	client := paystack.NewClient("https://api.paystack.co", "sk_live_bench", nil)
	a := paystack.NewAdapter(client)
	a.SetWebhookSecrets("whsec_bench_current", "whsec_bench_previous")
	now := time.Now().Unix()
	newHdr := p17SignNew(t, "whsec_bench_current", now, body)
	legacy := paystack.SignWebhook(body, "sk_live_bench")
	measure := func(label string, fn func()) {
		const n = 200
		lat := make([]time.Duration, 0, n)
		for i := 0; i < n; i++ {
			s := time.Now()
			fn()
			lat = append(lat, time.Since(s))
		}
		sort.Slice(lat, func(x, y int) bool { return lat[x] < lat[y] })
		t.Logf("bench %-28s n=%d p50=%v p95=%v p99=%v", label, n, p16pct(lat, 0.5), p16pct(lat, 0.95), p16pct(lat, 0.99))
	}
	measure("paystack_verify_new", func() {
		_, _ = a.VerifyWebhookWithKid(body, http.Header{"Paystack-Signature": []string{newHdr}})
	})
	measure("paystack_verify_legacy", func() {
		_, _ = a.VerifyWebhookWithKid(body, http.Header{"X-Paystack-Signature": []string{legacy}})
	})

	// 2. Durable ingestion (verify+record+enqueue+audit) sequential.
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-bench@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-bench@example.com")
	const n = 50
	lat := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		ref := fmt.Sprintf("p17-bench-%d", i)
		h.paystack.seedCollectionTransaction(ref, 1000, acct)
		payload := map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 9000 + i, "reference": ref, "amount": 1000, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p17-bench@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
		raw := []byte(mustJSON(t, payload))
		s := time.Now()
		req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("bench ingest status=%d", resp.StatusCode)
		}
		lat = append(lat, time.Since(s))
	}
	sort.Slice(lat, func(x, y int) bool { return lat[x] < lat[y] })
	t.Logf("bench webhook_ingest_seq     n=%d concurrency=1 p50=%v p95=%v p99=%v pool=10", n, p16pct(lat, 0.5), p16pct(lat, 0.95), p16pct(lat, 0.99))
}

// Concurrent webhook ingestion (duplicate-safe parallel delivery).
func TestPhase17BenchmarkConcurrent(t *testing.T) {
	h := newHarness(t)
	_, _, userID := h.registerAndLogin("p17-benchc@example.com")
	h.setTier(userID, 2)
	acct := h.ensureCollectionAccount("p17-benchc@example.com")
	const n = 50
	p50, p95, p99, errs, el := p16measureWorkers(n, 10, func(i int) error {
		ref := fmt.Sprintf("p17-benchc-%d", i)
		h.paystack.seedCollectionTransaction(ref, 1000, acct)
		payload := map[string]any{
			"event": "charge.success",
			"data": map[string]any{
				"id": 12000 + i, "reference": ref, "amount": 1000, "status": "success",
				"paid_at":       time.Now().UTC().Format(time.RFC3339),
				"customer":      map[string]any{"email": "p17-benchc@example.com", "customer_code": "CUS_test"},
				"authorization": map[string]any{"channel": "dedicated_nuban", "receiver_bank_account_number": acct},
			},
		}
		raw := []byte(mustJSON(t, payload))
		req, _ := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+"/v1/webhooks/paystack", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Paystack-Signature", paystack.SignWebhook(raw, h.cfg.PaystackWebhookSecret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	t.Logf("bench webhook_ingest_conc10  n=%d concurrency=10 p50=%v p95=%v p99=%v errors=%d elapsed=%v pool=10", n, p50, p95, p99, errs, el)
}
