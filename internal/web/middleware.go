package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"strings"

	"athena/internal/auth"
)

const (
	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	permissionsPolicy     = "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), " +
		"clipboard-read=(), clipboard-write=(self), display-capture=(), document-domain=(), encrypted-media=(), " +
		"fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), " +
		"picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()"

	// maxBodyBytes bounds every request body (largest legitimate body: a
	// 1 MiB .env import plus multipart overhead).
	maxBodyBytes = 2 << 20

	csrfFailedMsg   = "Request blocked (CSRF check failed). Reload the page."
	originFailedMsg = "Request blocked (origin check failed)."
)

type ctxKey int

const sessionKey ctxKey = iota

// sessionFrom returns the session attached by requireSession (zero if none).
func sessionFrom(r *http.Request) auth.Session {
	sess, _ := r.Context().Value(sessionKey).(auth.Session)
	return sess
}

// securityHeaders sets the browser hardening headers on every response,
// including the mux's own 404/405 replies, and bounds request bodies.
func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: under no-referrer browsers send
		// "Origin: null" (and no Referer) on plain form POSTs, which would make
		// checkOrigin reject the login and logout forms. same-origin still
		// never sends a referrer cross-origin.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", permissionsPolicy)
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		if len(s.app.Cfg.TrustedProxies) == 0 && r.Header.Get("X-Forwarded-For") != "" {
			s.xffWarning.Do(func() {
				log.Printf("WARNING: request with X-Forwarded-For received but ATHENA_TRUSTED_PROXIES is empty: " +
					"the header is ignored and every client appears as the proxy's address (shared login lockout, " +
					"broken token IP allowlists, useless audit IPs). Set ATHENA_TRUSTED_PROXIES to your reverse proxy's address or network.")
			})
		}
		next.ServeHTTP(w, r)
	})
}

// noStore marks the response as uncacheable.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// noDirListing refuses directory paths so the file server never lists them.
func noDirListing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originOf returns the lower-case scheme://host[:port], omitting default ports.
func originOf(scheme, host string) string {
	scheme, host = strings.ToLower(scheme), strings.ToLower(host)
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndexByte(host, ':')]
	}
	return scheme + "://" + host
}

// sameOrigin reports whether Origin equals BaseURL's origin or, when Origin
// is absent, whether Referer starts with that origin followed by "/".
func (s *server) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return strings.EqualFold(o, s.origin)
	}
	ref, prefix := r.Referer(), s.origin+"/"
	return len(ref) >= len(prefix) && strings.EqualFold(ref[:len(prefix)], prefix)
}

// checkOrigin rejects cross-origin state-changing requests with 403.
func (s *server) checkOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.sameOrigin(r) {
			http.Error(w, originFailedMsg, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// setSessionCookie writes the session cookie; maxAge < 0 deletes it.
func (s *server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows config (off only with ATHENA_INSECURE_COOKIES for local HTTP)
		Name:     s.cookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   s.secureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// requireSession attaches the live session to the request context or sends
// the client to the login page (HX-Redirect for htmx requests).
func (s *server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.cookieName)
		if err != nil || c.Value == "" {
			toLogin(w, r)
			return
		}
		sess, err := s.app.Sessions.Get(r.Context(), c.Value)
		if errors.Is(err, auth.ErrNoSession) {
			s.setSessionCookie(w, "", -1)
			toLogin(w, r)
			return
		}
		if err != nil {
			log.Printf("web: load session: %v", err)
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

func toLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// requireCSRF checks the session's synchronizer token on unsafe methods. The
// X-CSRF-Token header (sent by htmx) is preferred; otherwise the csrf_token
// form field is read, which parses the body.
func (s *server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		want := sessionFrom(r).CSRFToken
		got := r.Header.Get("X-CSRF-Token")
		if got == "" {
			got = r.PostFormValue("csrf_token")
		}
		if want == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			http.Error(w, csrfFailedMsg, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
