package payment

import (
	"context"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/payment/gateway"
	"github.com/Podugboch/PaySplit/internal/resilience"
	"github.com/go-chi/chi/v5"
)

// AdminHandler exposes provider status for administrators. It never returns
// credentials, headers, customer data or raw provider responses.
type AdminHandler struct {
	db       *database.DB
	registry *gateway.Registry
	breakers *resilience.Breakers
	health   *resilience.HealthMonitor
	metrics  *resilience.Metrics
}

// NewAdminHandler wires the provider status endpoint.
func NewAdminHandler(db *database.DB, registry *gateway.Registry, breakers *resilience.Breakers,
	health *resilience.HealthMonitor, metrics *resilience.Metrics) *AdminHandler {
	return &AdminHandler{db: db, registry: registry, breakers: breakers, health: health, metrics: metrics}
}

// Routes mounts the admin endpoints (register behind admin auth).
func (h *AdminHandler) Routes(r chi.Router) {
	r.Get("/admin/providers", h.providers)
}

func (h *AdminHandler) providers(w http.ResponseWriter, r *http.Request) {
	def := ""
	if p, err := h.registry.Default(); err == nil {
		def = p.Name()
	}
	providers := make([]map[string]any, 0)
	for _, name := range h.registry.Names() {
		p, err := h.registry.Get(name)
		if err != nil {
			continue
		}
		caps := p.Capabilities()
		capList := make([]string, 0)
		for _, c := range caps.List() {
			capList = append(capList, string(c))
		}
		providers = append(providers, map[string]any{
			"name": name, "default": name == def, "capabilities": capList,
			"health": h.health.Get(name),
		})
	}

	// Worker availability is derived from live job heartbeats, not from any
	// provider state.
	var activeWorkers int
	var lastHeartbeat any
	_ = h.db.Pool.QueryRow(r.Context(), `SELECT COUNT(DISTINCT locked_by), MAX(heartbeat_at)
		FROM jobs WHERE status = 'running'`).Scan(&activeWorkers, &lastHeartbeat)
	var pendingRecon, openDisc int64
	_ = h.db.Pool.QueryRow(r.Context(), `SELECT
		(SELECT COUNT(*) FROM payment_intents WHERE state IN ('submitted','processing','unknown')),
		(SELECT COUNT(*) FROM financial_discrepancies WHERE status = 'open')`).Scan(&pendingRecon, &openDisc)
	if h.metrics != nil {
		h.metrics.SetPendingReconciliation(pendingRecon)
		h.metrics.SetUnresolvedDiscrepancies(openDisc)
	}

	httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"providers": providers,
		"worker": map[string]any{
			"active_workers": activeWorkers, "last_heartbeat": lastHeartbeat,
			"available": activeWorkers > 0,
		},
		"circuit_breakers": h.breakers.Snapshot(),
		"health":           h.health.Snapshot(),
		"metrics":          h.metrics.Snapshot(),
	}})
}

var (
	_ = context.Background
	_ = time.Second
)
