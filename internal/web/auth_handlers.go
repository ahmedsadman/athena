package web

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"athena/internal/audit"
	"athena/internal/auth"
)

const (
	msgInvalidCredentials = "Invalid credentials" //nolint:gosec // user-facing message, not a credential
	msgLocked             = "Too many failed attempts. Try again in 15 minutes."
	msgBusy               = "Another login attempt is in progress."
)

// inFlight tracks keys with an operation in progress so that at most one runs
// per key. The zero value is ready to use.
type inFlight struct {
	mu   sync.Mutex
	keys map[string]struct{}
}

// acquire reserves key, reporting false if it is already taken.
func (f *inFlight) acquire(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, busy := f.keys[key]; busy {
		return false
	}
	if f.keys == nil {
		f.keys = map[string]struct{}{}
	}
	f.keys[key] = struct{}{}
	return true
}

func (f *inFlight) release(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.keys, key)
}

// loginData is the login page's view data.
type loginData struct {
	NotSetUp bool
	TOTP     bool
	Error    string
}

// errNoCookie is the ErrNoSession of a request without a session cookie, so
// callers can tell it from a stale cookie (which they should clear).
var errNoCookie = fmt.Errorf("%w: no cookie", auth.ErrNoSession)

// currentSession returns the live session for the request cookie. It returns
// an error wrapping auth.ErrNoSession when there is none: errNoCookie without
// a cookie, auth.ErrNoSession for an unknown or expired one.
func (s *server) currentSession(r *http.Request) (auth.Session, error) {
	c, err := r.Cookie(s.cookieName)
	if err != nil || c.Value == "" {
		return auth.Session{}, errNoCookie
	}
	return s.app.Sessions.Get(r.Context(), c.Value)
}

// existingSession is currentSession for pages that also work logged out: a
// lookup failure is logged and treated as no session.
func (s *server) existingSession(r *http.Request) (auth.Session, bool) {
	sess, err := s.currentSession(r)
	if err != nil {
		if !errors.Is(err, auth.ErrNoSession) {
			log.Printf("web: load session: %v", err)
		}
		return auth.Session{}, false
	}
	return sess, true
}

// renderLogin renders the login page in the right state for the admin account.
func (s *server) renderLogin(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	ctx := r.Context()
	setUp, err := s.app.Admin.IsSetUp(ctx)
	if err != nil {
		serverError(w, "login state", err)
		return
	}
	d := loginData{NotSetUp: !setUp, Error: errMsg}
	if setUp {
		if d.TOTP, err = s.app.Admin.TOTPEnabled(ctx); err != nil {
			serverError(w, "login state", err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, status, "login", d)
}

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.existingSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, http.StatusOK, "")
}

// limiterKey is the login limiter key of the request: the client IP, or
// "invalid" when it cannot be determined.
func (s *server) limiterKey(r *http.Request) string {
	if ip := s.ipString(r); ip != "" {
		return ip
	}
	return "invalid"
}

// guarded runs verify, a credential check, under the login limiter: refused
// with 429 while the client IP is locked or another attempt is in flight,
// delayed by the global throttle, and on ErrInvalidCredentials counted as a
// login failure (401) and audited as login.failed (plus login.locked when it
// locks the key) with actor and detail. It never resets the limiter; the
// caller decides (only login does). status is 0 on success; err is set only
// for unexpected failures, including the client going away while throttled.
func (s *server) guarded(r *http.Request, actor, detail string, verify func() error) (status int, msg string, err error) {
	ctx := r.Context()
	key := s.limiterKey(r)
	if s.loginLimiter.Locked(key) {
		return http.StatusTooManyRequests, msgLocked, nil
	}
	// One attempt in flight per key: otherwise a burst of parallel guesses
	// would all pass the Locked check before any failure is recorded.
	if !s.loginBusy.acquire(key) {
		return http.StatusTooManyRequests, msgBusy, nil
	}
	defer s.loginBusy.release(key)
	if d := s.throttle.Delay(); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return 0, "", ctx.Err()
		}
	}
	// Re-check right before verifying: the key may have locked meanwhile.
	if s.loginLimiter.Locked(key) {
		return http.StatusTooManyRequests, msgLocked, nil
	}
	err = verify()
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		lockedNow := s.loginLimiter.Fail(key)
		s.throttle.Fail()
		s.audit(r, audit.Entry{Event: audit.LoginFailed, ActorType: actor, Detail: detail})
		if lockedNow {
			s.audit(r, audit.Entry{Event: audit.LoginLocked, ActorType: actor})
		}
		return http.StatusUnauthorized, msgInvalidCredentials, nil
	case err != nil:
		return 0, "", err
	}
	return 0, "", nil
}

func (s *server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ipStr := s.ipString(r)
	var res auth.AuthResult
	status, msg, err := s.guarded(r, audit.ActorAnonymous, "", func() error {
		var err error
		res, err = s.app.Admin.Authenticate(ctx, r.PostFormValue("password"), r.PostFormValue("code"))
		return err
	})
	switch {
	case errors.Is(err, auth.ErrNotSetUp):
		s.renderLogin(w, r, http.StatusServiceUnavailable, "")
		return
	case err != nil && ctx.Err() != nil:
		return // the client went away (e.g. while throttled)
	case err != nil:
		serverError(w, "authenticate", err)
		return
	case status != 0:
		s.renderLogin(w, r, status, msg)
		return
	}

	s.loginLimiter.Reset(s.limiterKey(r))
	// Drop any session the browser still holds; every login gets a new ID.
	if old, ok := s.existingSession(r); ok {
		if err := s.app.Sessions.Delete(ctx, old.IDHash); err != nil {
			log.Printf("web: delete previous session: %v", err)
		}
	}
	cookie, _, err := s.app.Sessions.Create(ctx, ipStr, r.UserAgent())
	if err != nil {
		serverError(w, "create session", err)
		return
	}
	s.setSessionCookie(w, cookie, 0)
	s.audit(r, audit.Entry{Event: audit.LoginSucceeded, IP: ipStr})
	if res.UsedRecoveryCode {
		s.audit(r, audit.Entry{Event: audit.RecoveryCodeUsed, IP: ipStr})
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if err := s.app.Sessions.Delete(r.Context(), sess.IDHash); err != nil {
		serverError(w, "delete session", err)
		return
	}
	s.setSessionCookie(w, "", -1)
	s.audit(r, audit.Entry{Event: audit.Logout})
	// htmx gets HX-Redirect: its XHR would follow a 303 and swap the login
	// page into the current one.
	redirect(w, r, "/login")
}
