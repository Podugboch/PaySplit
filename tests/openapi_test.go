package tests

import (
	"bufio"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// TestOpenAPIMatchesRouter walks the real chi router and compares it with the
// paths declared in docs/openapi.yaml. It fails on either missing or extra
// operations so documentation cannot drift from the implementation.
func TestOpenAPIMatchesRouter(t *testing.T) {
	h := newHarness(t)
	routes, ok := h.app.Router.(chi.Routes)
	if !ok {
		t.Fatal("router is not a chi.Routes")
	}
	actual := map[string]bool{}
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		actual[method+" "+normalizePath(route)] = true
		return nil
	})
	if err != nil {
		t.Fatalf("walk routes: %v", err)
	}

	spec, err := parseOpenAPIPaths("../docs/openapi.yaml")
	if err != nil {
		t.Fatalf("parse openapi: %v", err)
	}

	for op := range spec {
		if !actual[op] {
			t.Errorf("documented but not implemented: %s", op)
		}
	}
	for op := range actual {
		if strings.Contains(op, "/v1/") || strings.HasSuffix(op, "/healthz") || strings.HasSuffix(op, "/readyz") {
			if !spec[op] {
				t.Errorf("implemented but not documented: %s", op)
			}
		}
	}
}

func normalizePath(p string) string {
	if p == "/" {
		return p
	}
	return strings.TrimSuffix(p, "/")
}

// parseOpenAPIPaths extracts "METHOD /path" operations from the paths section
// of the OpenAPI file. The document uses a simple, consistent layout, so a
// line-based parser is sufficient and avoids a YAML dependency.
func parseOpenAPIPaths(file string) (map[string]bool, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	inPaths := false
	current := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "paths:") {
			inPaths = true
			continue
		}
		if inPaths && strings.HasPrefix(line, "components:") {
			break
		}
		if !inPaths {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(line, "  /") && strings.HasSuffix(trimmed, ":") {
			current = normalizePath(strings.TrimSuffix(trimmed, ":"))
			continue
		}
		for _, m := range []string{"get:", "post:", "patch:", "put:", "delete:"} {
			if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") && strings.HasPrefix(trimmed, m) && current != "" {
				out[strings.ToUpper(strings.TrimSuffix(m, ":"))+" "+current] = true
			}
		}
	}
	return out, scanner.Err()
}
