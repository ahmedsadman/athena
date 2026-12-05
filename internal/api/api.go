// Package api serves the token-authenticated consumer endpoint and the health check.
package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"

	"athena/internal/audit"
	"athena/internal/dotenv"
	"athena/internal/netutil"
	"athena/internal/ratelimit"
	"athena/internal/tokens"
	"athena/internal/vault"
)

// Handler serves GET /api/secrets and GET /up.
type Handler struct {
	Tokens         *tokens.Service
	Vault          *vault.Vault
	Audit          *audit.Logger
	Limiter        *ratelimit.FailureLimiter
	TrustedProxies []netip.Prefix
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/secrets", h.secrets)
	mux.HandleFunc("GET /up", h.up)
}

func (h *Handler) up(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

func writeError(w http.ResponseWriter, code int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// bearer extracts the token from an "Authorization: Bearer <token>" header.
func bearer(r *http.Request) string {
	scheme, rest, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimLeft(rest, " ")
}

// wellFormed reports whether s looks like "ath_" + 43 base62 characters.
func wellFormed(s string) bool {
	if len(s) != 47 || s[:4] != "ath_" {
		return false
	}
	for i := 4; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func (h *Handler) secrets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	ip := netutil.ClientIP(r, h.TrustedProxies)
	key := ip.String()
	if h.Limiter.Locked(key) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	presented := bearer(r)
	tok, reason, err := h.Tokens.Authenticate(ctx, presented, ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if reason != "" {
		base := audit.Entry{IP: ip.String(), UserAgent: r.UserAgent()}
		if h.Limiter.Fail(key) {
			e := base
			e.ActorType, e.Event = audit.ActorAnonymous, audit.APIRateLimited
			_ = h.Audit.Log(ctx, nil, e)
		}
		e := base
		e.ActorType, e.Event = audit.ActorAnonymous, audit.TokenRejected
		if wellFormed(presented) {
			e.Detail = tokens.DisplayPrefix(presented)
		}
		e.Meta = map[string]any{"reason": string(reason)}
		_ = h.Audit.Log(ctx, nil, e)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "dotenv"
	}
	if format != "dotenv" && format != "json" && format != "shell" {
		writeError(w, http.StatusBadRequest, "invalid format")
		return
	}
	if tok.EnvironmentID == nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	values, err := h.Vault.GetAll(ctx, *tok.EnvironmentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	project, env, err := h.Vault.EnvironmentPath(ctx, *tok.EnvironmentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	var body []byte
	ct := "text/plain; charset=utf-8"
	switch format {
	case "json":
		ct = "application/json"
		body, err = dotenv.MarshalJSON(values)
	case "shell":
		body = dotenv.MarshalShell(values)
	default:
		body = dotenv.Marshal(values)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Audit before writing any value; a failed audit write must not leak secrets.
	if err := h.Audit.Log(ctx, nil, audit.Entry{
		ActorType: audit.ActorToken, ActorLabel: tok.Name, Event: audit.SecretsRead,
		Project: project, Environment: env, IP: ip.String(), UserAgent: r.UserAgent(),
		Meta: map[string]any{"format": format},
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(body)
}
