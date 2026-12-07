package web

import (
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"athena/internal/audit"
	"athena/internal/auth"
	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/validate"
	"athena/internal/vault"
)

const (
	msgWrongCurrent   = "Current password is incorrect"
	msgSetupExpired   = "Setup expired. Start again."
	msgRotateFailed   = "Rotation failed. Nothing was changed and the old key is still active. Check the server log and try again."
	msgNotAvailable   = "That is not an available key. Reload the keyring and try again."
	msgAmbiguous      = "More than one unused key. Remove extras before rotating."
	msgAlreadyActive  = "That key is already active."
	retiredAuditLimit = 500 // system audit records scanned for past rotations
)

// flash is a one-shot message shown in a settings panel.
type flash struct{ OK, Err string }

type totpEnrol struct {
	ID     string       // pending-store id (not the secret)
	QR     template.URL // data:image/png;base64,…
	Secret string       // grouped for manual entry, shown on purpose
	Err    string
}

type twoFAPanel struct {
	Enabled   bool
	CodesLeft int
	Enrol     *totpEnrol
	Codes     []string // fresh recovery codes, only in the response that made them
	Msg       flash
}

type sessionRow struct {
	IDHash, Browser, IP, LastSeen string
	Current                       bool
}

type keyOpt struct{ Short, Fingerprint string }

type keyPanel struct {
	Active    string   // short ID ("" when the active key is missing)
	Missing   string   // short ID of an active key absent from the keyring
	Available []keyOpt // unused keys that were never active
	Retired   []string // unused keys that were active before a rotation
	Ambiguous bool     // more than one unused key: rotation is refused
	EnvMode   bool
	KeyFile   string
	Msg       flash
}

type settingsPage struct {
	Password    flash
	TwoFA       twoFAPanel
	Sessions    []sessionRow
	SessionsMsg flash
	Key         keyPanel
}

func (s *server) registerSettingsRoutes(mux *http.ServeMux) {
	s.handle(mux, "GET /settings", s.settingsGet)
	s.handle(mux, "POST /settings/password", s.settingsPassword)
	s.handle(mux, "POST /settings/2fa/begin", s.settings2FABegin)
	s.handle(mux, "POST /settings/2fa/enable", s.settings2FAEnable)
	s.handle(mux, "POST /settings/2fa/disable", s.settings2FADisable)
	s.handle(mux, "POST /settings/2fa/recovery-codes", s.settingsRecoveryCodes)
	s.handle(mux, "POST /settings/sessions/{idhash}/revoke", s.settingsRevokeSession)
	s.handle(mux, "POST /settings/keyring/reload", s.settingsKeyringReload)
	s.handle(mux, "POST /settings/keyring/rotate", s.settingsKeyringRotate)
}

// settingsData loads the current state of every settings panel.
func (s *server) settingsData(r *http.Request) (settingsPage, error) {
	ctx := r.Context()
	var p settingsPage
	var err error
	if p.TwoFA.Enabled, err = s.app.Admin.TOTPEnabled(ctx); err != nil {
		return p, err
	}
	if p.TwoFA.Enabled {
		if p.TwoFA.CodesLeft, err = s.app.Admin.RecoveryCodesLeft(ctx); err != nil {
			return p, err
		}
	}
	sessions, err := s.app.Sessions.List(ctx)
	if err != nil {
		return p, err
	}
	cur := sessionFrom(r).IDHash
	for _, se := range sessions {
		row := sessionRow{IDHash: se.IDHash, Browser: browserSummary(se.UserAgent), IP: se.IP,
			LastSeen: ago(se.LastSeenAt), Current: se.IDHash == cur}
		if row.Current {
			row.LastSeen = "active now"
		}
		if row.IP == "" {
			row.IP = "unknown"
		}
		p.Sessions = append(p.Sessions, row)
	}
	p.Key, err = s.keyPanel(ctx)
	return p, err
}

func (s *server) keyPanel(ctx context.Context) (keyPanel, error) {
	kp := keyPanel{EnvMode: s.app.Cfg.UsesEnvKey(), KeyFile: s.app.Cfg.MasterKeyFile}
	ks, err := s.app.Vault.KeyringStatus(ctx)
	var missing *store.ActiveKeyMissingError
	switch {
	case errors.As(err, &missing):
		kp.Missing = missing.ShortID
		return kp, nil
	case err != nil:
		return kp, err
	}
	kp.Active = ks.Active.ShortID()
	kp.Ambiguous = len(ks.Unused) > 1
	retired := s.retiredKeys(ctx)
	for _, k := range ks.Unused {
		if retired[k.ShortID()] {
			kp.Retired = append(kp.Retired, k.ShortID())
		} else {
			kp.Available = append(kp.Available, keyOpt{Short: k.ShortID(), Fingerprint: k.Fingerprint()})
		}
	}
	return kp, nil
}

// retiredKeys returns the short IDs of keys rotated away from, according to
// the audit log, so a leftover old key is reported as "no longer used" rather
// than offered as a rotation target. Best effort: on error nothing is retired.
func (s *server) retiredKeys(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	recs, _, err := s.app.Audit.List(ctx, audit.Filter{Area: "system", Limit: retiredAuditLimit})
	if err != nil {
		log.Printf("web: read rotation history: %v", err)
		return out
	}
	for _, rec := range recs {
		if rec.Event != audit.MasterKeyRotated {
			continue
		}
		if from, ok := rec.Meta["from"].(string); ok {
			out[from] = true
		}
	}
	return out
}

// renderSettings writes the settings page. Error responses to htmx requests
// carry HX-Retarget so app.js swaps them in (htmx ignores 4xx/5xx otherwise).
func (s *server) renderSettings(w http.ResponseWriter, r *http.Request, status int, p settingsPage) {
	if status >= 400 && isHTMX(r) {
		w.Header().Set("HX-Retarget", "#main")
		w.Header().Set("HX-Reswap", "innerHTML")
	}
	s.render(w, r, status, "settings", p)
}

// loadSettings is settingsData that writes a 500 on failure.
func (s *server) loadSettings(w http.ResponseWriter, r *http.Request) (settingsPage, bool) {
	p, err := s.settingsData(r)
	if err != nil {
		serverError(w, "load settings", err)
		return p, false
	}
	return p, true
}

func (s *server) settingsGet(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.loadSettings(w, r); ok {
		s.renderSettings(w, r, http.StatusOK, p)
	}
}

// guarded runs verify, a credential check, under the login limiter: refused
// with 429 while the client IP is locked or another attempt is in flight,
// delayed by the global throttle, and on ErrInvalidCredentials counted as a
// login failure (401). Success does not reset the limiter; only login does.
// status is 0 on success; err is set only for unexpected failures.
func (s *server) guarded(r *http.Request, verify func() error) (status int, msg string, err error) {
	ctx := r.Context()
	key := s.ipString(r)
	if key == "" {
		key = "invalid"
	}
	if s.loginLimiter.Locked(key) {
		return http.StatusTooManyRequests, msgLocked, nil
	}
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
	if s.loginLimiter.Locked(key) {
		return http.StatusTooManyRequests, msgLocked, nil
	}
	err = verify()
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		lockedNow := s.loginLimiter.Fail(key)
		s.throttle.Fail()
		s.audit(r, audit.Entry{Event: audit.LoginFailed, Detail: "settings re-authentication"})
		if lockedNow {
			s.audit(r, audit.Entry{Event: audit.LoginLocked})
		}
		return http.StatusUnauthorized, msgInvalidCredentials, nil
	case err != nil:
		return 0, "", err
	}
	return 0, "", nil
}

// reauth verifies the password and, when enabled, the second factor.
func (s *server) reauth(r *http.Request) (int, string, error) {
	return s.guarded(r, func() error {
		res, err := s.app.Admin.Authenticate(r.Context(), r.PostFormValue("password"), r.PostFormValue("code"))
		if err == nil && res.UsedRecoveryCode {
			s.audit(r, audit.Entry{Event: audit.RecoveryCodeUsed})
		}
		return err
	})
}

func (s *server) settingsPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	current, next, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	status, msg := 0, ""
	var ve *validate.Error
	if next != confirm {
		status, msg = http.StatusUnprocessableEntity, "The new passwords don't match."
	} else if err := auth.ValidatePassword(next); errors.As(err, &ve) {
		status, msg = http.StatusUnprocessableEntity, ve.Msg
	} else {
		var err error
		status, msg, err = s.guarded(r, func() error {
			return s.app.Admin.ChangePassword(ctx, current, next, sessionFrom(r).IDHash)
		})
		if err != nil {
			serverError(w, "change password", err)
			return
		}
		if status == http.StatusUnauthorized {
			msg = msgWrongCurrent
		}
	}
	if status == 0 {
		s.audit(r, audit.Entry{Event: audit.PasswordChanged})
	}
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	if status != 0 {
		p.Password.Err = msg
		s.renderSettings(w, r, status, p)
		return
	}
	p.Password.OK = "Password updated. Every other session was logged out."
	s.renderSettings(w, r, http.StatusOK, p)
}

// groupSecret formats a base32 secret in groups of four for manual entry.
func groupSecret(secret string) string {
	var b strings.Builder
	for i := 0; i < len(secret); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(secret[i:min(i+4, len(secret))])
	}
	return b.String()
}

// totpURI is the otpauth URI for secret, identical to the one GenerateTOTP
// returns, so the QR code can be redrawn from the pending secret alone.
func totpURI(secret string) string {
	v := url.Values{}
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("issuer", "Athena")
	v.Set("period", "30")
	v.Set("secret", secret)
	return "otpauth://totp/Athena:admin?" + v.Encode()
}

func enrolment(id, secret string) (*totpEnrol, error) {
	png, err := auth.TOTPQRCode(totpURI(secret))
	if err != nil {
		return nil, err
	}
	return &totpEnrol{
		ID: id,
		// Built here from our own PNG bytes, so marking it safe is sound.
		QR:     template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), //nolint:gosec // data URL built from our own QR PNG bytes
		Secret: groupSecret(secret),
	}, nil
}

func (s *server) settings2FABegin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	if p.TwoFA.Enabled {
		p.TwoFA.Msg.Err = "Two-factor authentication is already on."
		s.renderSettings(w, r, http.StatusConflict, p)
		return
	}
	secret, _, err := auth.GenerateTOTP()
	if err != nil {
		serverError(w, "generate totp", err)
		return
	}
	id := s.totp.Put(sessionFrom(r).IDHash, secret)
	if p.TwoFA.Enrol, err = enrolment(id, secret); err != nil {
		serverError(w, "totp qr", err)
		return
	}
	s.renderSettings(w, r, http.StatusOK, p)
}

func (s *server) settings2FAEnable(w http.ResponseWriter, r *http.Request) {
	owner, id := sessionFrom(r).IDHash, r.PostFormValue("id")
	secret, found := s.totp.Get(owner, id)
	if !found {
		p, ok := s.loadSettings(w, r)
		if !ok {
			return
		}
		p.TwoFA.Msg.Err = msgSetupExpired
		s.renderSettings(w, r, http.StatusNotFound, p)
		return
	}
	codes, err := s.app.Admin.EnableTOTP(r.Context(), secret, r.PostFormValue("code"))
	status := http.StatusOK
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		status = http.StatusUnprocessableEntity
	case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
		s.totp.Delete(owner, id)
		status = http.StatusConflict
	case err != nil:
		serverError(w, "enable totp", err)
		return
	default:
		s.totp.Delete(owner, id)
		s.audit(r, audit.Entry{Event: audit.TOTPEnabled})
	}
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	switch status {
	case http.StatusUnprocessableEntity:
		if p.TwoFA.Enrol, err = enrolment(id, secret); err != nil {
			serverError(w, "totp qr", err)
			return
		}
		p.TwoFA.Enrol.Err = "That code didn't match. Enter the current code from your app."
	case http.StatusConflict:
		p.TwoFA.Msg.Err = "Two-factor authentication is already on."
	default:
		p.TwoFA.Codes = codes
		p.TwoFA.Msg.OK = "Two-factor authentication is on."
	}
	s.renderSettings(w, r, status, p)
}

func (s *server) settings2FADisable(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	on, err := s.app.Admin.TOTPEnabled(ctx)
	if err != nil {
		serverError(w, "totp state", err)
		return
	}
	status, msg := http.StatusConflict, "Two-factor authentication is already off."
	if on {
		// reauth checks the password and a TOTP or recovery code (auditing a
		// used recovery code), which is exactly what Admin.DisableTOTP checks.
		status, msg, err = s.reauth(r)
		if err == nil && status == 0 {
			err = s.app.Admin.ForceDisableTOTP(ctx)
		}
		if err != nil {
			serverError(w, "disable totp", err)
			return
		}
		if status == 0 {
			s.audit(r, audit.Entry{Event: audit.TOTPDisabled})
		}
	}
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	if status != 0 {
		p.TwoFA.Msg.Err = msg
		s.renderSettings(w, r, status, p)
		return
	}
	p.TwoFA.Msg.OK = "Two-factor authentication is off."
	s.renderSettings(w, r, http.StatusOK, p)
}

func (s *server) settingsRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	on, err := s.app.Admin.TOTPEnabled(ctx)
	if err != nil {
		serverError(w, "totp state", err)
		return
	}
	var codes []string
	status, msg := http.StatusConflict, "Two-factor authentication is off."
	if on {
		status, msg, err = s.reauth(r)
		if err != nil {
			serverError(w, "re-authenticate", err)
			return
		}
		if status == 0 {
			codes, err = s.app.Admin.RegenerateRecoveryCodes(ctx)
			switch {
			case errors.Is(err, auth.ErrTOTPNotEnabled):
				status, msg = http.StatusConflict, "Two-factor authentication is off."
			case err != nil:
				serverError(w, "regenerate recovery codes", err)
				return
			default:
				s.audit(r, audit.Entry{Event: audit.RecoveryCodesRegenerated})
			}
		}
	}
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	if status != 0 {
		p.TwoFA.Msg.Err = msg
		s.renderSettings(w, r, status, p)
		return
	}
	p.TwoFA.Codes = codes
	p.TwoFA.Msg.OK = "New recovery codes issued. The old ones no longer work."
	s.renderSettings(w, r, http.StatusOK, p)
}

func (s *server) settingsRevokeSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("idhash")
	var status int
	var msg string
	if id == sessionFrom(r).IDHash {
		status, msg = http.StatusBadRequest, "This is your current session. Use Log out to end it."
	} else {
		sessions, err := s.app.Sessions.List(ctx)
		if err != nil {
			serverError(w, "list sessions", err)
			return
		}
		status, msg = http.StatusNotFound, "That session no longer exists."
		for _, se := range sessions {
			if se.IDHash == id {
				status, msg = http.StatusOK, ""
				break
			}
		}
		if status == http.StatusOK {
			if err := s.app.Sessions.Delete(ctx, id); err != nil {
				serverError(w, "delete session", err)
				return
			}
			// A short prefix identifies the row; the full hash stays out of the log.
			s.audit(r, audit.Entry{Event: audit.SessionRevoked, Detail: id[:min(8, len(id))]})
		}
	}
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	if status != http.StatusOK {
		p.SessionsMsg.Err = msg
	} else {
		p.SessionsMsg.OK = "Session logged out."
	}
	s.renderSettings(w, r, status, p)
}

// errActiveKeyAbsent refuses a reload whose keys lack the active key.
type errActiveKeyAbsent struct{ short string }

func (e errActiveKeyAbsent) Error() string { return "active key " + e.short + " absent" }

func (s *server) settingsKeyringReload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	activeFP, haveActive, err := store.GetMeta(ctx, s.app.Store.DB, store.MetaActiveKey)
	if err != nil {
		serverError(w, "read active key", err)
		return
	}
	// Swapping in a keyring without the active key would stop every
	// decryption (and TOTP login) at once; refuse it and keep the old keys.
	err = s.app.Ring.ReloadIf(func(keys []*crypto.MasterKey) error {
		if !haveActive {
			return nil
		}
		for _, k := range keys {
			if k.Fingerprint() == activeFP {
				return nil
			}
		}
		return errActiveKeyAbsent{short: crypto.ShortIDOf(activeFP)}
	})
	n := len(s.app.Ring.Keys())
	meta := map[string]any{"ok": err == nil, "keys": n}
	var absent errActiveKeyAbsent
	if errors.As(err, &absent) {
		meta["error"] = "active key missing from keyring"
	}
	s.audit(r, audit.Entry{Event: audit.KeyringReloaded, Meta: meta})
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	switch {
	case errors.As(err, &absent):
		p.Key.Msg.Err = "Keyring not reloaded: it does not contain the active key " + absent.short +
			". Put that key back in " + s.keySource() + "."
		s.renderSettings(w, r, http.StatusUnprocessableEntity, p)
		return
	case err != nil:
		// Keyring errors name line numbers and problems, never key material.
		p.Key.Msg.Err = "Keyring not reloaded: " + err.Error() + ". Athena keeps using the keys it had."
		s.renderSettings(w, r, http.StatusUnprocessableEntity, p)
		return
	}
	p.Key.Msg.OK = "Keyring reloaded: " + plural(n, "key") + "."
	s.renderSettings(w, r, http.StatusOK, p)
}

// keySource names where the keys live, for messages.
func (s *server) keySource() string {
	if s.app.Cfg.UsesEnvKey() {
		return "ATHENA_MASTER_KEY"
	}
	return "master.keys"
}

func (s *server) settingsKeyringRotate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	target := r.PostFormValue("target")
	fail := func(status int, msg string) {
		p, ok := s.loadSettings(w, r)
		if !ok {
			return
		}
		p.Key.Msg.Err = msg
		s.renderSettings(w, r, status, p)
	}

	ks, err := s.app.Vault.KeyringStatus(ctx)
	var missing *store.ActiveKeyMissingError
	switch {
	case errors.As(err, &missing):
		// The panel shows the missing-key banner; nothing can be rotated.
		fail(http.StatusConflict, "Rotation is not possible while the active key is missing from the keyring.")
		return
	case err != nil:
		serverError(w, "keyring status", err)
		return
	}
	var newShort string
	for _, k := range ks.Unused {
		if k.Fingerprint() == target {
			newShort = k.ShortID()
		}
	}
	if newShort == "" {
		fail(http.StatusUnprocessableEntity, msgNotAvailable)
		return
	}
	status, msg, err := s.reauth(r)
	if err != nil {
		serverError(w, "re-authenticate", err)
		return
	}
	if status != 0 {
		fail(status, msg)
		return
	}

	oldShort := ks.Active.ShortID()
	err = s.app.Vault.Rotate(ctx, target)
	// The outcome must be audited even if the client has gone away.
	ar := r.WithContext(context.WithoutCancel(ctx))
	switch {
	case errors.Is(err, vault.ErrRotationAmbiguous):
		fail(http.StatusUnprocessableEntity, msgAmbiguous)
		return
	case errors.Is(err, vault.ErrAlreadyActive):
		fail(http.StatusUnprocessableEntity, msgAlreadyActive)
		return
	case errors.Is(err, vault.ErrUnknownKey):
		fail(http.StatusUnprocessableEntity, msgNotAvailable)
		return
	case err != nil:
		// Vault errors name environments and steps, never values or keys.
		log.Printf("web: master key rotation failed: %v", err)
		s.audit(ar, audit.Entry{Event: audit.MasterKeyRotationFailed, Meta: map[string]any{"error": err.Error()}})
		fail(http.StatusInternalServerError, msgRotateFailed)
		return
	}
	s.audit(ar, audit.Entry{Event: audit.MasterKeyRotated, Meta: map[string]any{"from": oldShort, "to": newShort}})
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	// The warning must show even if the audit write above failed.
	seen := false
	for _, k := range p.Key.Retired {
		seen = seen || k == oldShort
	}
	if !seen {
		p.Key.Retired = append(p.Key.Retired, oldShort)
		kept := p.Key.Available[:0]
		for _, k := range p.Key.Available {
			if k.Short != oldShort {
				kept = append(kept, k)
			}
		}
		p.Key.Available = kept
	}
	p.Key.Msg.OK = "Rotated to " + newShort + ". Every value is now encrypted with the new key."
	s.renderSettings(w, r, http.StatusOK, p)
}

// browserSummary reduces a User-Agent to "Browser · OS".
func browserSummary(ua string) string {
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(ua, s) {
				return true
			}
		}
		return false
	}
	b := "Other"
	switch {
	case has("Edg/", "EdgA/", "EdgiOS/"):
		b = "Edge"
	case has("Firefox/", "FxiOS/"):
		b = "Firefox"
	case has("Chrome/", "CriOS/"):
		b = "Chrome"
	case has("Safari/"):
		b = "Safari"
	case strings.HasPrefix(ua, "curl/"):
		b = "curl"
	}
	o := "Other"
	switch {
	case has("iPhone", "iPad", "iPod"):
		o = "iOS"
	case has("Android"):
		o = "Android"
	case has("Windows"):
		o = "Windows"
	case has("Macintosh", "Mac OS X"):
		o = "macOS"
	case has("Linux", "X11"):
		o = "Linux"
	}
	return b + " · " + o
}
