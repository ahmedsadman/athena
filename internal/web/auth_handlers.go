package web

import (
	"errors"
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

// currentSession returns the live session for the request cookie, if any.
func (s *server) currentSession(r *http.Request) (auth.Session, bool) {
	c, err := r.Cookie(s.cookieName)
	if err != nil || c.Value == "" {
		return auth.Session{}, false
	}
	sess, err := s.app.Sessions.Get(r.Context(), c.Value)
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
		log.Printf("web: login state: %v", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	d := loginData{NotSetUp: !setUp, Error: errMsg}
	if setUp {
		if d.TOTP, err = s.app.Admin.TOTPEnabled(ctx); err != nil {
			log.Printf("web: login state: %v", err)
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, status, "login", d)
}

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, http.StatusOK, "")
}

func (s *server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ipStr := s.ipString(r)
	key := ipStr
	if key == "" {
		key = "invalid"
	}
	if s.loginLimiter.Locked(key) {
		s.renderLogin(w, r, http.StatusTooManyRequests, msgLocked)
		return
	}
	// One attempt in flight per key: otherwise a burst of parallel guesses
	// would all pass the Locked check before any failure is recorded.
	if !s.loginBusy.acquire(key) {
		s.renderLogin(w, r, http.StatusTooManyRequests, msgBusy)
		return
	}
	defer s.loginBusy.release(key)
	if d := s.throttle.Delay(); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
	// Re-check right before verifying: the key may have locked meanwhile.
	if s.loginLimiter.Locked(key) {
		s.renderLogin(w, r, http.StatusTooManyRequests, msgLocked)
		return
	}

	res, err := s.app.Admin.Authenticate(ctx, r.PostFormValue("password"), r.PostFormValue("code"))
	switch {
	case errors.Is(err, auth.ErrNotSetUp):
		s.renderLogin(w, r, http.StatusServiceUnavailable, "")
		return
	case errors.Is(err, auth.ErrInvalidCredentials):
		lockedNow := s.loginLimiter.Fail(key)
		s.throttle.Fail()
		anon := audit.Entry{ActorType: audit.ActorAnonymous, IP: ipStr}
		e := anon
		e.Event = audit.LoginFailed
		s.audit(r, e)
		if lockedNow {
			e = anon
			e.Event = audit.LoginLocked
			s.audit(r, e)
		}
		s.renderLogin(w, r, http.StatusUnauthorized, msgInvalidCredentials)
		return
	case err != nil:
		log.Printf("web: authenticate: %v", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	s.loginLimiter.Reset(key)
	// Drop any session the browser still holds; every login gets a new ID.
	if old, ok := s.currentSession(r); ok {
		if err := s.app.Sessions.Delete(ctx, old.IDHash); err != nil {
			log.Printf("web: delete previous session: %v", err)
		}
	}
	cookie, _, err := s.app.Sessions.Create(ctx, ipStr, r.UserAgent())
	if err != nil {
		log.Printf("web: create session: %v", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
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
		log.Printf("web: delete session: %v", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, "", -1)
	s.audit(r, audit.Entry{Event: audit.Logout})
	if isHTMX(r) {
		// XHR would follow a 303 and swap the login page into the current one.
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
