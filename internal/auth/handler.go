package auth

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Podugboch/PaySplit/internal/httpx"
	"github.com/Podugboch/PaySplit/internal/middleware"
	"github.com/go-chi/chi/v5"
)

// Handler exposes auth HTTP endpoints.
type Handler struct {
	svc *Service
}

// NewHandler builds the auth handler.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// PublicRoutes mounts unauthenticated auth endpoints.
func (h *Handler) PublicRoutes(r chi.Router) {
	r.Post("/register", h.register)
	r.Post("/login", h.login)
	r.Post("/refresh", h.refresh)
	r.Post("/logout", h.logout)
	r.Post("/verify-email", h.verifyEmail)
	r.Post("/resend-verification", h.resendVerification)
	r.Post("/forgot-password", h.forgotPassword)
	r.Post("/reset-password", h.resetPassword)
}

type registerRequest struct {
	Email     string  `json:"email"`
	Password  string  `json:"password"`
	FirstName string  `json:"first_name"`
	LastName  string  `json:"last_name"`
	Phone     *string `json:"phone"`
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	fields := map[string]string{}
	if strings.TrimSpace(req.Email) == "" {
		fields["email"] = "Email is required."
	}
	if req.Password == "" {
		fields["password"] = "Password is required."
	}
	if strings.TrimSpace(req.FirstName) == "" {
		fields["first_name"] = "First name is required."
	}
	if len(fields) > 0 {
		httpx.Validation(w, fields)
		return
	}
	u, err := h.svc.Register(r.Context(), RegisterInput(req))
	if err != nil {
		h.writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{
		"data":    u,
		"message": "Account created. Check your email to verify your address.",
	})
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := httpx.Decode(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "Request body is not valid JSON.")
		return
	}
	if req.Email == "" || req.Password == "" {
		httpx.Validation(w, map[string]string{"email": "Email and password are required."})
		return
	}
	loginCtx := r.Context()
	if c, cerr := r.Cookie("paysplit_device"); cerr == nil {
		loginCtx = WithDeviceRaw(loginCtx, c.Value)
	}
	pair, preauth, purpose, err := h.svc.LoginOrMFA(loginCtx, req.Email, req.Password, r.UserAgent(), middleware.ClientIP(r))
	if err != nil {
		h.writeErr(w, err)
		return
	}
	if pair != nil && pair.DeviceRaw != "" {
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- device-signal cookie only (not a session credential): HttpOnly+SameSite set, Secure follows process TLS termination; trusted-proxy Secure derivation tracked as residual R-63
			Name: "paysplit_device", Value: pair.DeviceRaw, Path: "/", HttpOnly: true,
			Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600,
		})
	}
	if preauth != "" {
		httpx.JSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"mfa_required": true, "challenge": preauth, "purpose": purpose, "ttl_seconds": 300,
		}})
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": pair})
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.RefreshToken == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "refresh_token is required.")
		return
	}
	pair, err := h.svc.Refresh(r.Context(), req.RefreshToken, r.UserAgent(), middleware.ClientIP(r))
	if err != nil {
		h.writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": pair})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.RefreshToken == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "refresh_token is required.")
		return
	}
	if err := h.svc.Logout(r.Context(), req.RefreshToken); err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "Could not log out.")
		return
	}
	httpx.NoContent(w)
}

type tokenRequest struct {
	Token string `json:"token"`
}

func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Token == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "token is required.")
		return
	}
	if err := h.svc.VerifyEmail(r.Context(), req.Token); err != nil {
		h.writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"message": "Email verified."})
}

type emailRequest struct {
	Email string `json:"email"`
}

func (h *Handler) resendVerification(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Email == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "email is required.")
		return
	}
	_ = h.svc.ResendVerification(r.Context(), req.Email)
	httpx.JSON(w, http.StatusAccepted, map[string]any{"message": "If the account exists and is unverified, an email has been sent."})
}

func (h *Handler) forgotPassword(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Email == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "email is required.")
		return
	}
	_ = h.svc.ForgotPassword(r.Context(), req.Email)
	httpx.JSON(w, http.StatusAccepted, map[string]any{"message": "If the account exists, a password reset email has been sent."})
}

type resetPasswordRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetPasswordRequest
	if err := httpx.Decode(w, r, &req); err != nil || req.Token == "" || req.Password == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "token and password are required.")
		return
	}
	if err := h.svc.ResetPassword(r.Context(), req.Token, req.Password); err != nil {
		h.writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"message": "Password updated. Please sign in again."})
}

func (h *Handler) writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrEmailTaken):
		httpx.Error(w, http.StatusConflict, "email_taken", "An account with this email already exists.")
	case errors.Is(err, ErrInvalidCredentials):
		httpx.Error(w, http.StatusUnauthorized, "invalid_credentials", "Invalid email or password.")
	case errors.Is(err, ErrEmailNotVerified):
		httpx.Error(w, http.StatusForbidden, "email_not_verified", "Verify your email address before signing in.")
	case errors.Is(err, ErrAccountInactive):
		httpx.Error(w, http.StatusForbidden, "account_inactive", "This account is not active.")
	case errors.Is(err, ErrInvalidToken):
		httpx.Error(w, http.StatusBadRequest, "invalid_token", "The token is invalid, expired or already used.")
	case errors.Is(err, ErrWeakPassword):
		httpx.Error(w, http.StatusUnprocessableEntity, "weak_password", "Password does not meet the minimum requirements.")
	case errors.Is(err, ErrInvalidEmail):
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_email", "Enter a valid email address.")
	default:
		httpx.Error(w, http.StatusInternalServerError, "internal_error", "An unexpected error occurred.")
	}
}
