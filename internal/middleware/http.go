package middleware

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Podugboch/PaySplit/internal/httpx"
)

// CORS returns a strict allow-list CORS middleware.
func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[o] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				if _, ok := allowed[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Request-ID")
					w.Header().Set("Access-Control-Expose-Headers", "X-Request-ID, Idempotency-Replayed")
					w.Header().Set("Access-Control-Max-Age", "600")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SecurityHeaders sets conservative browser security headers. The
// API serves JSON only (no HTML documents), so a maximally restrictive
// CSP is safe here and on provider callbacks (machine-to-machine
// responses ignore CSP). HSTS is added by SecurityHeadersWithHSTS when
// the deployment is HTTPS (production + https BaseURL).
func SecurityHeaders(next http.Handler) http.Handler {
	return SecurityHeadersWithHSTS(false)(next)
}

// SecurityHeadersWithHSTS optionally adds Strict-Transport-Security.
func SecurityHeadersWithHSTS(hsts bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			if hsts {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// LimitBody caps request bodies globally (JSON decoding also caps per request).
func LimitBody(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > maxBytes {
				httpx.Error(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Request body is too large.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// ParsePagination extracts bounded limit/offset query parameters.
func ParsePagination(r *http.Request, defaultLimit, maxLimit int) (limit, offset int) {
	limit = defaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = min(n, maxLimit)
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	return limit, offset
}

// ClientIP extracts the caller address without trusting forwarded headers by
// default (a reverse proxy must be configured deliberately).
//
// RemoteAddr is normally "ip:port" (IPv4) or "[ipv6]:port". Splitting on the
// first ':' is WRONG for IPv6 ("[::1]:8080" would yield "["), which
// then fails PostgreSQL inet casts downstream (refresh-token/audit inserts).
// Use net.SplitHostPort and strip any IPv6 zone suffix.
func ClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return stripZone(host)
	}
	h := strings.TrimSpace(r.RemoteAddr)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return stripZone(h)
}

// ParseTrustedProxies parses configured proxy CIDRs. Empty input means
// "trust no proxy" (the historical, safe default). Invalid entries are
// reported so configuration fails fast instead of silently widening trust.
func ParseTrustedProxies(cidrs []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", c, err)
		}
		out = append(out, n)
	}
	return out, nil
}

// ClientIPTrusted resolves the client IP, trusting X-Forwarded-For only
// when RemoteAddr belongs to a configured trusted proxy CIDR.
// The leftmost XFF entry is the originating client ONLY under that
// condition; otherwise RemoteAddr wins (spoof-proof default).
func ClientIPTrusted(r *http.Request, proxies []*net.IPNet) string {
	remote := ClientIP(r)
	if len(proxies) == 0 {
		return remote
	}
	ip := net.ParseIP(remote)
	if ip == nil {
		return remote
	}
	trusted := false
	for _, n := range proxies {
		if n.Contains(ip) {
			trusted = true
			break
		}
	}
	if !trusted {
		return remote
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remote
	}
	// Rightmost-untrusted walk (Phase 19 §17): the leftmost entry is
	// trustworthy only if every hop is trusted — a client-supplied
	// XFF prepended before a trusted proxy would otherwise spoof the
	// apparent client. Walk from the right, consuming trusted hops;
	// the first untrusted entry is the client. Any malformed entry
	// fails closed to RemoteAddr.
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		entry := stripZone(strings.TrimSpace(parts[i]))
		ip := net.ParseIP(entry)
		if ip == nil {
			return remote
		}
		trustedHop := false
		for _, n := range proxies {
			if n.Contains(ip) {
				trustedHop = true
				break
			}
		}
		if !trustedHop {
			return entry
		}
	}
	// Every hop trusted: the leftmost entry is the originating client.
	leftmost := stripZone(strings.TrimSpace(parts[0]))
	if net.ParseIP(leftmost) != nil {
		return leftmost
	}
	return remote
}

func stripZone(host string) string {
	if i := strings.Index(host, "%"); i >= 0 {
		return host[:i]
	}
	return host
}
