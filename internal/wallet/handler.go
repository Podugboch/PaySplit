package wallet

import (
	"errors"
	"net/http"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Handler exposes wallet endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the wallet handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Routes mounts authenticated wallet endpoints.
func (h *Handler) Routes(r chi.Router) {
	r.Get("/", h.list)
	r.Get("/{walletID}", h.get)
	r.Get("/{walletID}/transactions", h.statement)
	r.Get("/{walletID}/statement", h.statementFiltered)
	r.Get("/{walletID}/receipts/{entryID}", h.receipt)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	wallets, err := h.svc.List(r.Context(), middleware.UserID(r.Context()))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not load wallets.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": wallets})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	walletID, ok := parseWalletID(w, r)
	if !ok {
		return
	}
	wallet, err := h.svc.Get(r.Context(), middleware.UserID(r.Context()), walletID)
	if err != nil {
		writeWalletErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": wallet})
}

func (h *Handler) statement(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 50, 200)
	walletID, ok := parseWalletID(w, r)
	if !ok {
		return
	}
	entries, err := h.svc.Statement(r.Context(), middleware.UserID(r.Context()), walletID, nil, nil, limit, offset)
	if err != nil {
		writeWalletErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": entries, "limit": limit, "offset": offset})
}

func (h *Handler) statementFiltered(w http.ResponseWriter, r *http.Request) {
	limit, offset := middleware.ParsePagination(r, 50, 200)
	walletID, ok := parseWalletID(w, r)
	if !ok {
		return
	}
	from, err := parseTime(r.URL.Query().Get("from"))
	if err != nil {
		httpx.Validation(w, map[string]string{"from": "Must be an RFC3339 timestamp."})
		return
	}
	to, err := parseTime(r.URL.Query().Get("to"))
	if err != nil {
		httpx.Validation(w, map[string]string{"to": "Must be an RFC3339 timestamp."})
		return
	}
	entries, err := h.svc.Statement(r.Context(), middleware.UserID(r.Context()), walletID, from, to, limit, offset)
	if err != nil {
		writeWalletErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": entries, "limit": limit, "offset": offset})
}

func (h *Handler) receipt(w http.ResponseWriter, r *http.Request) {
	walletID, ok := parseWalletID(w, r)
	if !ok {
		return
	}
	entryID, err := uuid.Parse(chi.URLParam(r, "entryID"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid receipt id.")
		return
	}
	receipt, err := h.svc.Receipt(r.Context(), middleware.UserID(r.Context()), walletID, entryID)
	if err != nil {
		writeWalletErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": receipt})
}

func parseWalletID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "walletID"))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_id", "Invalid wallet id.")
		return uuid.Nil, false
	}
	return id, true
}

func parseTime(v string) (*time.Time, error) {
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func writeWalletErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrWalletNotFound), errors.Is(err, database.ErrNotFound):
		httpx.Error(w, http.StatusNotFound, "wallet_not_found", "Wallet not found.")
	case errors.Is(err, ErrInsufficientWalletBalance):
		httpx.Error(w, http.StatusUnprocessableEntity, "insufficient_funds", "Insufficient wallet balance.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
