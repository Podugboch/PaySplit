package user

import (
	"net/http"
	"strings"

	"github.com/Podugboch/PaySplit/internal/audit"
	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Handler exposes profile endpoints.
type Handler struct {
	db   *database.DB
	repo *Repository
}

// NewHandler builds the profile handler.
func NewHandler(db *database.DB, repo *Repository) *Handler {
	return &Handler{db: db, repo: repo}
}

// Routes mounts /users endpoints on an already authenticated router.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/me", h.me)
	r.Patch("/me", h.updateMe)
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	u, err := h.repo.GetByID(r.Context(), h.db.Pool, middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "user_not_found", "User not found.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": u})
}

type updateProfileRequest struct {
	FirstName *string `json:"first_name"`
	LastName  *string `json:"last_name"`
	Phone     *string `json:"phone"`
}

func (h *Handler) updateMe(w http.ResponseWriter, r *http.Request) {
	// The authenticated user is loaded first so omitted fields keep values.
	u, err := h.repo.GetByID(r.Context(), h.db.Pool, middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "user_not_found", "User not found.")
		return
	}
	var req updateProfileRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	fields := map[string]string{}
	first, last := u.FirstName, u.LastName
	phone := u.Phone
	if req.FirstName != nil {
		first = strings.TrimSpace(*req.FirstName)
		if first == "" || len(first) > 100 {
			fields["first_name"] = "Must be between 1 and 100 characters."
		}
	}
	if req.LastName != nil {
		last = strings.TrimSpace(*req.LastName)
		if len(last) > 100 {
			fields["last_name"] = "Must be at most 100 characters."
		}
	}
	if req.Phone != nil {
		p := strings.TrimSpace(*req.Phone)
		if p != "" && (len(p) > 20 || len(p) < 7) {
			fields["phone"] = "Must be a valid phone number."
		}
		if p == "" {
			phone = nil
		} else {
			phone = &p
		}
	}
	if len(fields) > 0 {
		httpx.Validation(w, fields)
		return
	}
	// Identity-attribute change security (KYC remediation): changing the
	// legal name of a KYC-verified user revokes KYC privileges atomically
	// (tier reset + refresh-token revocation + audit) until re-verification
	// succeeds. Balances and ledger history are untouched; financial
	// operations are tier-gated from the DB, so they restrict immediately.
	nameChanged := first != u.FirstName || last != u.LastName
	needsReset := nameChanged && (u.KYCTier > 0 || u.KYCStatus == "verified")
	var updated *User
	err = h.db.WithTx(r.Context(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var uerr error
		updated, uerr = h.repo.UpdateProfile(r.Context(), tx, u.ID, first, last, phone)
		if uerr != nil {
			return uerr
		}
		if !needsReset {
			if nameChanged {
				actorID := u.ID
				return audit.Record(r.Context(), tx, audit.Entry{
					ActorID: &actorID, ActorType: "user",
					Action: "profile_name_changed_pre_kyc", Entity: "user", EntityID: u.ID.String(),
					Metadata: map[string]any{"prior_tier": u.KYCTier, "prior_status": u.KYCStatus},
					IP:       middleware.ClientIP(r), UserAgent: r.UserAgent(),
				})
			}
			return nil
		}
		if uerr := h.repo.UpdateKYC(r.Context(), tx, u.ID, "not_started", 0); uerr != nil {
			return uerr
		}
		if uerr := h.repo.RevokeRefreshTokens(r.Context(), tx, u.ID); uerr != nil {
			return uerr
		}
		actorID := u.ID
		return audit.Record(r.Context(), tx, audit.Entry{
			ActorID: &actorID, ActorType: "user",
			Action: "kyc_revoked_profile_name_change", Entity: "user", EntityID: u.ID.String(),
			Metadata: map[string]any{"prior_tier": u.KYCTier, "prior_status": u.KYCStatus},
			IP:       middleware.ClientIP(r), UserAgent: r.UserAgent(),
		})
	})
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not update profile.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": updated})
}
