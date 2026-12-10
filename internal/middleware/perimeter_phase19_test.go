package middleware

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Phase 19 §17: rightmost-untrusted XFF walk.
func TestClientIPTrustedRightmostUntrusted(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"10.0.0.0/8", "2001:db8:ff00::/48"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		remote string
		xff    string
		want   string
	}{
		{"direct untrusted ignores XFF", "203.0.113.9:5000", "1.2.3.4", "203.0.113.9"},
		{"single trusted proxy", "10.0.0.5:5000", "203.0.113.9", "203.0.113.9"},
		{"spoofed prepend behind trusted proxy", "10.0.0.5:5000", "6.6.6.6, 203.0.113.9", "203.0.113.9"},
		{"two trusted hops", "10.0.0.5:5000", "203.0.113.9, 10.0.0.9", "203.0.113.9"},
		{"all trusted uses leftmost", "10.0.0.5:5000", "10.0.0.7, 10.0.0.9", "10.0.0.7"},
		{"malformed entry fails closed", "10.0.0.5:5000", "203.0.113.9, garbage", "10.0.0.5"},
		{"malformed left of client ignored", "10.0.0.5:5000", "garbage, 203.0.113.9", "203.0.113.9"},
		{"empty xff", "10.0.0.5:5000", "", "10.0.0.5"},
		{"ipv6 trusted hop", "[2001:db8:ff00::1]:5000", "203.0.113.9", "203.0.113.9"},
		{"ipv4-mapped remote", "[::ffff:10.0.0.5]:5000", "203.0.113.9", "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := ClientIPTrusted(req, proxies); got != tc.want {
				t.Fatalf("ClientIPTrusted(remote=%q xff=%q) = %q, want %q", tc.remote, tc.xff, got, tc.want)
			}
		})
	}
	// No proxies configured: XFF always ignored.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:5000"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ClientIPTrusted(req, nil); got != "203.0.113.9" {
		t.Fatalf("no-proxy ClientIPTrusted=%q", got)
	}
}

// Phase 19 §19: security headers incl. CSP and conditional HSTS.
func TestSecurityHeadersPhase19(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	for _, hsts := range []bool{false, true} {
		rec := httptest.NewRecorder()
		SecurityHeadersWithHSTS(hsts)(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
			t.Fatalf("hsts=%v CSP=%q", hsts, rec.Header().Get("Content-Security-Policy"))
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("hsts=%v base headers missing: %v", hsts, rec.Header())
		}
		gotHSTS := rec.Header().Get("Strict-Transport-Security")
		if hsts && !strings.HasPrefix(gotHSTS, "max-age=31536000") {
			t.Fatalf("hsts enabled but header=%q", gotHSTS)
		}
		if !hsts && gotHSTS != "" {
			t.Fatalf("hsts disabled but header set: %q", gotHSTS)
		}
	}
}

// Phase 19 §18: oversized bodies are refused before the handler runs
// (413 payload_too_large); in-limit bodies pass through untouched (raw
// bytes preserved for webhook signature verification).
func TestLimitBodyRejectsOversizedBeforeHandler(t *testing.T) {
	called := false
	h := LimitBody(8)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		body := make([]byte, 64)
		n, _ := r.Body.Read(body)
		_ = n
		w.WriteHeader(200)
	}))
	// Declared oversized Content-Length: rejected pre-handler.
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 100)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("oversized: code=%d called=%v", rec.Code, called)
	}
	// In-limit body reaches the handler.
	called = false
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("12345678"))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !called {
		t.Fatalf("in-limit: code=%d called=%v", rec.Code, called)
	}
}

// Final acceptance §G: duplicate forwarding headers, conflicting
// Forwarded/X-Real-IP, spoofed proto, and excessively long chains. Only
// X-Forwarded-For from a trusted peer is ever consulted; other headers
// are ignored entirely, and Go's Header.Get returns the first XFF line.
func TestClientIPTrustedAdversarialHeaders(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(remote string, mutate func(*http.Request)) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		mutate(req)
		return req
	}
	// Duplicate XFF headers: first line wins (second line is unreachable
	// to the parser — a spoofer gains nothing by adding lines).
	req := mk("10.0.0.5:5000", func(r *http.Request) {
		r.Header.Add("X-Forwarded-For", "203.0.113.9")
		r.Header.Add("X-Forwarded-For", "6.6.6.6")
	})
	if got := ClientIPTrusted(req, proxies); got != "203.0.113.9" {
		t.Fatalf("duplicate XFF = %q, want first-line client 203.0.113.9", got)
	}
	// Conflicting X-Real-IP / Forwarded are never consulted.
	req = mk("10.0.0.5:5000", func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Real-IP", "6.6.6.6")
		r.Header.Set("Forwarded", "for=6.6.6.6")
		r.Header.Set("X-Forwarded-Proto", "https")
	})
	if got := ClientIPTrusted(req, proxies); got != "203.0.113.9" {
		t.Fatalf("conflicting headers = %q, want XFF client 203.0.113.9", got)
	}
	// Spoofed X-Forwarded-Proto does not enable HSTS (HSTS is wired from
	// config/BaseURL in internal/app, never from request headers).
	rec := httptest.NewRecorder()
	h := SecurityHeadersWithHSTS(false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.Header.Set("X-Forwarded-Proto", "https")
	r2.TLS = nil
	h.ServeHTTP(rec, r2)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("spoofed X-Forwarded-Proto enabled HSTS")
	}
	// Excessively long chain: rightmost-untrusted walk still resolves
	// the real client behind 100 trusted hops.
	parts := []string{"203.0.113.9"}
	for i := 0; i < 100; i++ {
		parts = append(parts, "10.0.0.9")
	}
	req = mk("10.0.0.5:5000", func(r *http.Request) { r.Header.Set("X-Forwarded-For", strings.Join(parts, ", ")) })
	if got := ClientIPTrusted(req, proxies); got != "203.0.113.9" {
		t.Fatalf("100-hop chain = %q, want 203.0.113.9", got)
	}
	// Empty entries in the chain fail closed.
	req = mk("10.0.0.5:5000", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.9,, 10.0.0.9") })
	if got := ClientIPTrusted(req, proxies); got != "10.0.0.5" {
		t.Fatalf("empty-entry chain = %q, want fail-closed 10.0.0.5", got)
	}
}

// Final acceptance §G: real TCP behavior of the production-mirrored
// server limits (MaxHeaderBytes 32KiB as in cmd/api; ReadHeaderTimeout
// shortened for test speed — the production value is 5s).
func TestRealServerHeaderAndBodyLimits(t *testing.T) {
	mux := LimitBody(64)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 300 * time.Millisecond,
		MaxHeaderBytes:    32 << 10,
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = srv
	ts.Start()
	defer ts.Close()

	// Oversized header over a real socket: server rejects (431).
	big := strings.Repeat("a", 64<<10)
	req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	req.Header.Set("X-Big", big)
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		status := resp.StatusCode
		resp.Body.Close()
		if status != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("oversized header accepted with status %d, want 431 rejection", status)
		}
	}

	// Chunked oversized body cannot bypass LimitBody: the handler's
	// read is capped by MaxBytesReader and fails.
	req, _ = http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(strings.Repeat("x", 4096)))
	req.ContentLength = -1 // force chunked
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("chunked request error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(body) > 64 {
		t.Fatalf("chunked oversized: status=%d bodylen=%d, want 400 and capped body", resp.StatusCode, len(body))
	}

	// In-limit chunked body passes through byte-identical (raw-body
	// webhook signature verification depends on this).
	req, _ = http.NewRequest(http.MethodPost, ts.URL, strings.NewReader("signed-payload"))
	req.ContentLength = -1
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "signed-payload" {
		t.Fatalf("in-limit chunked: status=%d body=%q", resp.StatusCode, body)
	}

	// Slow headers: server times out the header read (300ms test value;
	// production is ReadHeaderTimeout=5s in cmd/api).
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n"))
	time.Sleep(1200 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, rerr := bufio.NewReader(conn).ReadString('\n')
	if rerr == nil && strings.Contains(line, "200") {
		t.Fatalf("slow-header request was served: %q", line)
	}

	// Malformed request line: connection-level rejection, server stays up.
	conn2, err := net.DialTimeout("tcp", strings.TrimPrefix(ts.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_, _ = conn2.Write([]byte("GARBAGE\r\n\r\n"))
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _ := conn2.Read(buf)
	if n > 0 && strings.Contains(string(buf[:n]), "200") {
		t.Fatalf("malformed request served: %q", buf[:n])
	}
	// Server still healthy afterwards (connection reuse/new conn).
	resp, err = http.Get(ts.URL)
	if err != nil {
		t.Fatalf("server unhealthy after malformed request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("post-malformed status=%d, want 200", resp.StatusCode)
	}
}

// Phase 19 §19: CORS allowlist (no wildcard, no credentials for strangers).
func TestCORSPhase19(t *testing.T) {
	h := CORS([]string{"https://app.example.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for _, tc := range []struct{ origin, want string }{
		{"https://app.example.com", "https://app.example.com"},
		{"https://evil.example.com", ""},
		{"null", ""},
		{"", ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tc.want {
			t.Fatalf("origin=%q ACAO=%q want %q", tc.origin, got, tc.want)
		}
		if tc.origin == "https://evil.example.com" && rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatal("credentials allowed for unapproved origin")
		}
	}
}
