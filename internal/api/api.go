// Package api serves the token-authenticated consumer endpoint and the health check.
package api

import (
	"encoding/json"
	"log"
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
	mux.HandleFunc("HEAD /api/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})
}

func (h *Handler) up(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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

func (h *Handler) secrets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	ip := netutil.ClientIP(r, h.TrustedProxies)
	key, ipStr := "invalid", ""
	if ip.IsValid() {
		key, ipStr = ip.String(), ip.String()
	}
	if h.Limiter.Locked(key) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	presented := bearer(r)
	tok, reason, err := h.Tokens.Authenticate(ctx, presented, ip)
	if err != nil {
		log.Printf("api: authenticate token failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if reason != "" {
		base := audit.Entry{IP: ipStr, UserAgent: r.UserAgent()}
		if h.Limiter.Fail(key) {
			e := base
			e.ActorType, e.Event = audit.ActorAnonymous, audit.APIRateLimited
			if err := h.Audit.Log(ctx, nil, e); err != nil {
				log.Printf("api: audit %s failed: %v", e.Event, err)
			}
		}
		e := base
		e.ActorType, e.Event = audit.ActorAnonymous, audit.TokenRejected
		if tokens.WellFormed(presented) {
			e.Detail = tokens.DisplayPrefix(presented)
		}
		e.Meta = map[string]any{"reason": string(reason)}
		if err := h.Audit.Log(ctx, nil, e); err != nil {
			log.Printf("api: audit %s failed: %v", e.Event, err)
		}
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
		log.Printf("api: token %d has no environment", tok.ID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	values, err := h.Vault.GetAll(ctx, *tok.EnvironmentID)
	if err != nil {
		log.Printf("api: load secrets failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	project, env, err := h.Vault.EnvironmentPath(ctx, *tok.EnvironmentID)
	if err != nil {
		log.Printf("api: resolve environment failed: %v", err)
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
		log.Printf("api: encode %s failed: %v", format, err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Audit before writing any value; a failed audit write must not leak secrets.
	if err := h.Audit.Log(ctx, nil, audit.Entry{
		ActorType: audit.ActorToken, ActorLabel: tok.Name, Event: audit.SecretsRead,
		Project: project, Environment: env, IP: ipStr, UserAgent: r.UserAgent(),
		Meta: map[string]any{"format": format},
	}); err != nil {
		log.Printf("api: audit %s failed: %v", audit.SecretsRead, err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(body)
}
