package web

import (
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"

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
	msgTOTPAlreadyOn  = "Two-factor authentication is already on."
	msgTOTPOff        = "Two-factor authentication is off."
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

// settingsData loads the current state of every settings panel. extraRetired
// is the short ID of a key to report as retired regardless of the audit log
// ("" for none).
func (s *server) settingsData(r *http.Request, extraRetired string) (settingsPage, error) {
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
	p.Key, err = s.keyPanel(ctx, extraRetired)
	return p, err
}

func (s *server) keyPanel(ctx context.Context, extraRetired string) (keyPanel, error) {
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
	if len(ks.Unused) == 0 {
		return kp, nil
	}
	retired := s.retiredKeys(ctx, extraRetired)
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
// the audit log, plus extra (if not ""), so a leftover old key is reported as
// "no longer used" rather than offered as a rotation target. Best effort: on
// error only extra is retired.
func (s *server) retiredKeys(ctx context.Context, extra string) map[string]bool {
	out := map[string]bool{}
	if extra != "" {
		out[extra] = true
	}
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
	if status >= 400 {
		retarget(w, r, "#main", "innerHTML")
	}
	s.render(w, r, status, "settings", p)
}

// loadSettings is settingsData that writes a 500 on failure.
func (s *server) loadSettings(w http.ResponseWriter, r *http.Request) (settingsPage, bool) {
	p, err := s.settingsData(r, "")
	if err != nil {
		serverError(w, "load settings", err)
		return p, false
	}
	return p, true
}

// settingsReply reloads the settings page, applies set (a panel message and
// any one-off data) and renders it with status.
func (s *server) settingsReply(w http.ResponseWriter, r *http.Request, status int, set func(*settingsPage)) {
	p, ok := s.loadSettings(w, r)
	if !ok {
		return
	}
	set(&p)
	s.renderSettings(w, r, status, p)
}

// settingsFlash is settingsReply that puts msg in the panel picked by at: as
// an error for status >= 400, as a success otherwise.
func (s *server) settingsFlash(w http.ResponseWriter, r *http.Request, status int, at func(*settingsPage) *flash, msg string) {
	s.settingsReply(w, r, status, func(p *settingsPage) {
		if f := at(p); status >= 400 {
			f.Err = msg
		} else {
			f.OK = msg
		}
	})
}

// Panel selectors for settingsFlash.
func passwordFlash(p *settingsPage) *flash { return &p.Password }
func twoFAFlash(p *settingsPage) *flash    { return &p.TwoFA.Msg }
func sessionsFlash(p *settingsPage) *flash { return &p.SessionsMsg }
func keyFlash(p *settingsPage) *flash      { return &p.Key.Msg }

func (s *server) settingsGet(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.loadSettings(w, r); ok {
		s.renderSettings(w, r, http.StatusOK, p)
	}
}

// reauthDetail marks settings re-authentication failures in the audit log.
const reauthDetail = "settings re-authentication"

// settingsGuarded is guarded for an action of the logged-in admin.
func (s *server) settingsGuarded(r *http.Request, verify func() error) (int, string, error) {
	return s.guarded(r, audit.ActorAdmin, reauthDetail, verify)
}

// reauth verifies the password and, when enabled, the second factor.
func (s *server) reauth(r *http.Request) (int, string, error) {
	return s.settingsGuarded(r, func() error {
		res, err := s.app.Admin.Authenticate(r.Context(), r.PostFormValue("password"), r.PostFormValue("code"))
		if err == nil && res.UsedRecoveryCode {
			s.audit(r, audit.Entry{Event: audit.RecoveryCodeUsed})
		}
		return err
	})
}

func (s *server) settingsPassword(w http.ResponseWriter, r *http.Request) {
	current, next, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	if next != confirm {
		s.settingsFlash(w, r, http.StatusUnprocessableEntity, passwordFlash, "The new passwords don't match.")
		return
	}
	var ve *validate.Error
	if err := auth.ValidatePassword(next); errors.As(err, &ve) {
		s.settingsFlash(w, r, http.StatusUnprocessableEntity, passwordFlash, ve.Msg)
		return
	}
	status, msg, err := s.settingsGuarded(r, func() error {
		return s.app.Admin.ChangePassword(r.Context(), current, next, sessionFrom(r).IDHash)
	})
	if err != nil {
		serverError(w, "change password", err)
		return
	}
	if status == http.StatusUnauthorized {
		msg = msgWrongCurrent
	}
	if status != 0 {
		s.settingsFlash(w, r, status, passwordFlash, msg)
		return
	}
	s.audit(r, audit.Entry{Event: audit.PasswordChanged})
	s.settingsFlash(w, r, http.StatusOK, passwordFlash, "Password updated. Every other session was logged out.")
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
		p.TwoFA.Msg.Err = msgTOTPAlreadyOn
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
		s.settingsFlash(w, r, http.StatusNotFound, twoFAFlash, msgSetupExpired)
		return
	}
	codes, err := s.app.Admin.EnableTOTP(r.Context(), secret, r.PostFormValue("code"))
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		enrol, err := enrolment(id, secret)
		if err != nil {
			serverError(w, "totp qr", err)
			return
		}
		enrol.Err = "That code didn't match. Enter the current code from your app."
		s.settingsReply(w, r, http.StatusUnprocessableEntity, func(p *settingsPage) { p.TwoFA.Enrol = enrol })
	case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
		s.totp.Delete(owner, id)
		s.settingsFlash(w, r, http.StatusConflict, twoFAFlash, msgTOTPAlreadyOn)
	case err != nil:
		serverError(w, "enable totp", err)
	default:
		s.totp.Delete(owner, id)
		s.audit(r, audit.Entry{Event: audit.TOTPEnabled})
		s.settingsReply(w, r, http.StatusOK, func(p *settingsPage) {
			p.TwoFA.Codes = codes
			p.TwoFA.Msg.OK = "Two-factor authentication is on."
		})
	}
}

func (s *server) settings2FADisable(w http.ResponseWriter, r *http.Request) {
	on, err := s.app.Admin.TOTPEnabled(r.Context())
	if err != nil {
		serverError(w, "totp state", err)
		return
	}
	if !on {
		s.settingsFlash(w, r, http.StatusConflict, twoFAFlash, "Two-factor authentication is already off.")
		return
	}
	// reauth checks the password and a TOTP or recovery code (auditing a used
	// recovery code), which is exactly what Admin.DisableTOTP checks.
	status, msg, err := s.reauth(r)
	if err == nil && status == 0 {
		err = s.app.Admin.ForceDisableTOTP(r.Context())
	}
	if err != nil {
		serverError(w, "disable totp", err)
		return
	}
	if status != 0 {
		s.settingsFlash(w, r, status, twoFAFlash, msg)
		return
	}
	s.audit(r, audit.Entry{Event: audit.TOTPDisabled})
	s.settingsFlash(w, r, http.StatusOK, twoFAFlash, "Two-factor authentication is off.")
}

func (s *server) settingsRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	on, err := s.app.Admin.TOTPEnabled(ctx)
	if err != nil {
		serverError(w, "totp state", err)
		return
	}
	if !on {
		s.settingsFlash(w, r, http.StatusConflict, twoFAFlash, msgTOTPOff)
		return
	}
	status, msg, err := s.reauth(r)
	if err != nil {
		serverError(w, "re-authenticate", err)
		return
	}
	if status != 0 {
		s.settingsFlash(w, r, status, twoFAFlash, msg)
		return
	}
	codes, err := s.app.Admin.RegenerateRecoveryCodes(ctx)
	switch {
	case errors.Is(err, auth.ErrTOTPNotEnabled):
		s.settingsFlash(w, r, http.StatusConflict, twoFAFlash, msgTOTPOff)
	case err != nil:
		serverError(w, "regenerate recovery codes", err)
	default:
		s.audit(r, audit.Entry{Event: audit.RecoveryCodesRegenerated})
		s.settingsReply(w, r, http.StatusOK, func(p *settingsPage) {
			p.TwoFA.Codes = codes
			p.TwoFA.Msg.OK = "New recovery codes issued. The old ones no longer work."
		})
	}
}

func (s *server) settingsRevokeSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("idhash")
	if id == sessionFrom(r).IDHash {
		s.settingsFlash(w, r, http.StatusBadRequest, sessionsFlash, "This is your current session. Use Log out to end it.")
		return
	}
	sessions, err := s.app.Sessions.List(ctx)
	if err != nil {
		serverError(w, "list sessions", err)
		return
	}
	if !slices.ContainsFunc(sessions, func(se auth.Session) bool { return se.IDHash == id }) {
		s.settingsFlash(w, r, http.StatusNotFound, sessionsFlash, "That session no longer exists.")
		return
	}
	if err := s.app.Sessions.Delete(ctx, id); err != nil {
		serverError(w, "delete session", err)
		return
	}
	// A short prefix identifies the row; the full hash stays out of the log.
	s.audit(r, audit.Entry{Event: audit.SessionRevoked, Detail: id[:min(8, len(id))]})
	s.settingsFlash(w, r, http.StatusOK, sessionsFlash, "Session logged out.")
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
	switch {
	case errors.As(err, &absent):
		s.settingsFlash(w, r, http.StatusUnprocessableEntity, keyFlash,
			"Keyring not reloaded: it does not contain the active key "+absent.short+
				". Put that key back in "+s.keySource()+".")
	case err != nil:
		// Keyring errors name line numbers and problems, never key material.
		s.settingsFlash(w, r, http.StatusUnprocessableEntity, keyFlash,
			"Keyring not reloaded: "+err.Error()+". Athena keeps using the keys it had.")
	default:
		s.settingsFlash(w, r, http.StatusOK, keyFlash, "Keyring reloaded: "+plural(n, "key")+".")
	}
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
	fail := func(status int, msg string) { s.settingsFlash(w, r, status, keyFlash, msg) }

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
	// oldShort is retired explicitly: the warning must show even if the audit
	// write above failed.
	p, err := s.settingsData(r, oldShort)
	if err != nil {
		serverError(w, "load settings", err)
		return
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
