// Package web serves the htmx admin UI and mounts the consumer API.
package web

import (
	"errors"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"athena/internal/api"
	"athena/internal/app"
	"athena/internal/audit"
	"athena/internal/netutil"
	"athena/internal/ratelimit"
	"athena/ui"
)

// Deps are the collaborators of the web handler.
type Deps struct {
	App          *app.App
	API          *api.Handler
	LoginLimiter *ratelimit.FailureLimiter
	Throttle     *ratelimit.GlobalThrottle
}

type server struct {
	app          *app.App
	api          *api.Handler
	loginLimiter *ratelimit.FailureLimiter
	throttle     *ratelimit.GlobalThrottle
	loginBusy    inFlight // limiter keys with a login attempt in progress
	pages        *templates
	cookieName   string
	secureCookie bool
	origin       string // scheme://host[:port] of BaseURL
	imports      *pendingStore[pendingImport]
	totp         *pendingStore[string] // TOTP secrets awaiting a first valid code
	xffWarning   sync.Once             // logs once: X-Forwarded-For seen without trusted proxies
}

// NewFromApp builds the production rate limiters and API handler, then New.
func NewFromApp(a *app.App) (http.Handler, error) {
	return New(Deps{
		App: a,
		API: &api.Handler{
			Tokens:         a.Tokens,
			Vault:          a.Vault,
			Audit:          a.Audit,
			Limiter:        ratelimit.NewFailureLimiter(30, 5*time.Minute, 5*time.Minute, time.Now),
			TrustedProxies: a.Cfg.TrustedProxies,
		},
		LoginLimiter: ratelimit.NewFailureLimiter(5, 15*time.Minute, 15*time.Minute, time.Now),
		Throttle:     ratelimit.NewGlobalThrottle(20, time.Minute, 2*time.Second, 10*time.Second, time.Now),
	})
}

// New returns the root handler: securityHeaders around the route mux.
func New(d Deps) (http.Handler, error) {
	if d.App == nil || d.API == nil || d.LoginLimiter == nil || d.Throttle == nil {
		return nil, errors.New("web: incomplete dependencies")
	}
	if d.App.Cfg.BaseURL == nil {
		return nil, errors.New("web: BaseURL is required")
	}
	pages, err := parseTemplates(ui.Templates)
	if err != nil {
		return nil, err
	}
	s := &server{
		app:          d.App,
		api:          d.API,
		loginLimiter: d.LoginLimiter,
		throttle:     d.Throttle,
		pages:        pages,
		cookieName:   "__Host-athena_session",
		secureCookie: true,
		imports:      newPendingStore[pendingImport](pendingTTL),
		totp:         newPendingStore[string](pendingTTL),
		origin:       originOf(d.App.Cfg.BaseURL.Scheme, d.App.Cfg.BaseURL.Host),
	}
	if d.App.Cfg.InsecureCookies {
		s.cookieName, s.secureCookie = "athena_session", false
		log.Printf("WARNING: ATHENA_INSECURE_COOKIES is set: session cookies are sent without Secure. Use only for local development over plain HTTP.")
	}
	if msg := baseURLCookieWarning(d.App.Cfg.BaseURL, d.App.Cfg.InsecureCookies); msg != "" {
		log.Print(msg)
	}
	return s.routes()
}

// baseURLCookieWarning explains the silent login loop that follows from a
// plain-http BaseURL on a non-loopback host: browsers drop the Secure session
// cookie there. Loopback hosts are exempt (browsers treat them as secure).
func baseURLCookieWarning(u *url.URL, insecureCookies bool) string {
	if u.Scheme != "http" || insecureCookies {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return ""
	}
	return "WARNING: ATHENA_BASE_URL uses http:// on a non-local host while session cookies are Secure: " +
		"browsers will drop the cookie and login will loop. Serve Athena over https (recommended) " +
		"or set ATHENA_INSECURE_COOKIES=true for plain-HTTP testing only."
}

func (s *server) routes() (http.Handler, error) {
	static, err := fs.Sub(ui.Static, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()

	// Public routes.
	mux.Handle("GET /static/", http.StripPrefix("/static/", noDirListing(http.FileServerFS(static))))
	s.api.Register(mux) // GET /api/secrets, HEAD /api/secrets, GET /up
	mux.HandleFunc("GET /login", s.loginPage)
	mux.Handle("POST /login", s.checkOrigin(http.HandlerFunc(s.loginSubmit)))

	// Authenticated routes.
	s.handle(mux, "GET /{$}", s.home)
	s.registerProjectRoutes(mux)
	s.registerSecretRoutes(mux)
	s.registerImportRoutes(mux)
	s.registerTokenRoutes(mux)
	s.registerAuditRoutes(mux)
	s.registerSettingsRoutes(mux)
	s.handle(mux, "POST /logout", s.logout)

	return s.securityHeaders(mux), nil
}

// handle registers an authenticated route: requireSession → noStore. It fails
// closed: only "GET " and "HEAD " patterns skip checkOrigin and requireCSRF;
// every other pattern (any other method, or none) gets both.
func (s *server) handle(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	s.handleLimit(mux, pattern, 0, h)
}

// handleLimit is handle with a body cap (bytes, 0 = none beyond the global
// one) applied outermost, so it also bounds the body parse that requireCSRF
// does when the token is sent as a form field rather than a header.
func (s *server) handleLimit(mux *http.ServeMux, pattern string, limit int64, h http.HandlerFunc) {
	var handler http.Handler = h
	if strings.HasPrefix(pattern, http.MethodGet+" ") || strings.HasPrefix(pattern, http.MethodHead+" ") {
		handler = s.requireSession(noStore(handler))
	} else {
		handler = s.checkOrigin(s.requireSession(noStore(s.requireCSRF(handler))))
	}
	if limit > 0 {
		inner := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			inner.ServeHTTP(w, r)
		})
	}
	mux.Handle(pattern, handler)
}

// clientIP resolves the request's client address honouring trusted proxies.
func (s *server) clientIP(r *http.Request) netip.Addr {
	return netutil.ClientIP(r, s.app.Cfg.TrustedProxies)
}

// ipString returns the client IP for storage, or "" if it is unknown.
func (s *server) ipString(r *http.Request) string {
	if ip := s.clientIP(r); ip.IsValid() {
		return ip.String()
	}
	return ""
}

// audit logs e, defaulting the actor to admin and filling IP and user agent.
// Failures are logged to stderr and never fail the request.
func (s *server) audit(r *http.Request, e audit.Entry) {
	if err := s.auditStrict(r, e); err != nil {
		log.Printf("web: audit %s failed: %v", e.Event, err)
	}
}

// auditStrict records e and returns the write error. Use it where the action
// must not proceed unaudited (reveal, copy, edit).
func (s *server) auditStrict(r *http.Request, e audit.Entry) error {
	if e.ActorType == "" {
		e.ActorType = audit.ActorAdmin
	}
	if e.IP == "" {
		e.IP = s.ipString(r)
	}
	if e.UserAgent == "" {
		e.UserAgent = r.UserAgent()
	}
	return s.app.Audit.Log(r.Context(), nil, e)
}
