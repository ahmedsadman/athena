package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"athena/internal/audit"
	"athena/internal/auth"
	"athena/internal/crypto"
	"athena/internal/tokens"
)

var (
	totpSecretRe = regexp.MustCompile(`<code id="totp-secret"[^>]*>([A-Z2-7 ]+)</code>`)
	pendingIDRe  = regexp.MustCompile(`<input type="hidden" name="id" value="([A-Za-z0-9_-]+)">`)
	recoveryRe   = regexp.MustCompile(`<li><code>([a-z2-9]{5}-[a-z2-9]{5})</code></li>`)
	revokeRe     = regexp.MustCompile(`/settings/sessions/([0-9a-f]{64})/revoke`)
)

func TestSettingsPageRenders(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, body := e.get(t, c, "/settings")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	ks, err := e.app.Vault.KeyringStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Change password", "Two-factor authentication", "Active sessions",
		"this session", "Master key", "Active key: <code>" + ks.Active.ShortID() + "</code>",
		"Reload keyring", "master.keys", "openssl rand -base64 32",
		"openssl rand -base64 32 | sudo tee -a /etc/athena/master.keys",
		"openssl rand -base64 32 | sudo tee -a keys/master.keys"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The container path is not a host path: never offer it as one.
	if strings.Contains(body, "&gt;&gt; "+e.app.Cfg.MasterKeyFile) {
		t.Error("rotation step appends to the container key path")
	}
}

func TestChangePasswordKillsOtherSessions(t *testing.T) {
	e := newTestEnv(t)
	c1 := e.login(t)
	c2 := e.login(t)
	const next = "a brand new long passphrase"
	resp, body := e.post(t, c1, "/settings/password", url.Values{
		"current": {e.password}, "new": {next}, "confirm": {next}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Password updated") {
		t.Fatalf("change: status %d %q", resp.StatusCode, body)
	}
	if strings.Contains(body, next) || strings.Contains(body, e.password) {
		t.Error("password echoed in response")
	}
	if resp, _ := e.get(t, c2, "/"); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("other session: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := e.get(t, c1, "/"); resp.StatusCode != http.StatusOK {
		t.Errorf("current session: status %d", resp.StatusCode)
	}
	if rec := e.lastAudit(t); rec.Event != audit.PasswordChanged || strings.Contains(rec.Detail+rec.UserAgent, next) {
		t.Errorf("audit = %+v", rec)
	}
	if resp, _ := e.loginWith(t, e.client(t), next, ""); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("login with new password: %d", resp.StatusCode)
	}
}

func TestChangePasswordWrongCurrent(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	const next = "a brand new long passphrase"
	resp, body := e.post(t, c, "/settings/password", url.Values{
		"current": {"not the password at all"}, "new": {next}, "confirm": {next}})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Current password is incorrect") {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	if strings.Contains(body, next) || strings.Contains(body, "not the password at all") {
		t.Error("password echoed")
	}
	if slices.Contains(e.auditEvents(t), audit.PasswordChanged) {
		t.Error("password.changed audited on failure")
	}
	// Mismatch and too short are 422 and do not touch the password.
	resp, body = e.post(t, c, "/settings/password", url.Values{
		"current": {e.password}, "new": {next}, "confirm": {next + "x"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "The new passwords don&#39;t match.") {
		t.Errorf("mismatch: status %d %q", resp.StatusCode, body)
	}
	resp, body = e.post(t, c, "/settings/password", url.Values{
		"current": {e.password}, "new": {"short"}, "confirm": {"short"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Use at least 12 characters.") {
		t.Errorf("short: status %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.loginWith(t, e.client(t), e.password, ""); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("old password no longer works: %d", resp.StatusCode)
	}
}

func TestEnable2FAFlow(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, body := e.post(t, c, "/settings/2fa/begin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin: status %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, `<img src="data:image/png;base64,`) {
		t.Errorf("no QR image in %q", body)
	}
	sm, im := totpSecretRe.FindStringSubmatch(body), pendingIDRe.FindStringSubmatch(body)
	if sm == nil || im == nil {
		t.Fatalf("no secret or pending id in %q", body)
	}
	secret := strings.ReplaceAll(sm[1], " ", "")
	id := im[1]
	if strings.Contains(body, `value="`+secret) {
		t.Error("secret in a form field")
	}

	// A wrong code keeps the enrolment open.
	resp, body = e.post(t, c, "/settings/2fa/enable", url.Values{"id": {id}, "code": {wrongCode(t, secret)}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "That code didn&#39;t match") {
		t.Fatalf("wrong code: status %d %q", resp.StatusCode, body)
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); on {
		t.Fatal("enabled after wrong code")
	}

	resp, body = e.post(t, c, "/settings/2fa/enable", url.Values{"id": {id}, "code": {codeAt(t, secret, time.Now())}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable: status %d %q", resp.StatusCode, body)
	}
	codes := recoveryRe.FindAllStringSubmatch(body, -1)
	if len(codes) != 8 {
		t.Fatalf("got %d recovery codes in %q", len(codes), body)
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); !on {
		t.Fatal("TOTP not enabled")
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.TOTPEnabled {
		t.Errorf("audit = %+v", rec)
	}
	raw, _ := json.Marshal(rec)
	for _, m := range codes {
		if strings.Contains(string(raw), m[1]) {
			t.Error("recovery code in audit")
		}
	}

	// The pending enrolment is consumed.
	if resp, _ := e.post(t, c, "/settings/2fa/enable", url.Values{"id": {id}, "code": {codeAt(t, secret, time.Now())}}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("reused id: status %d", resp.StatusCode)
	}

	// Codes are never shown again, nor the secret.
	_, body = e.get(t, c, "/settings")
	if strings.Contains(body, codes[0][1]) || strings.Contains(body, sm[1]) {
		t.Error("settings page repeats recovery codes or secret")
	}
	if !strings.Contains(body, "8 recovery codes left") {
		t.Errorf("missing codes-left count in %q", body)
	}

	anon := e.client(t)
	if _, body := e.get(t, anon, "/login"); !strings.Contains(body, `name="code"`) {
		t.Error("login form has no code field")
	}
	if resp, _ := e.loginWith(t, anon, e.password, codes[0][1]); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("recovery code login: %d", resp.StatusCode)
	}
}

func TestTOTPURIMatchesGenerator(t *testing.T) {
	secret, uri, err := auth.GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	if got := totpURI(secret); got != uri {
		t.Errorf("totpURI = %q, want %q", got, uri)
	}
}

func TestEnableForeignOrExpiredID(t *testing.T) {
	e := newTestEnv(t)
	c1 := e.login(t)
	c2 := e.login(t)
	_, body := e.post(t, c1, "/settings/2fa/begin", nil)
	sm, im := totpSecretRe.FindStringSubmatch(body), pendingIDRe.FindStringSubmatch(body)
	if sm == nil || im == nil {
		t.Fatalf("no secret or pending id in %q", body)
	}
	secret := strings.ReplaceAll(sm[1], " ", "")
	resp, body := e.post(t, c2, "/settings/2fa/enable", url.Values{"id": {im[1]}, "code": {codeAt(t, secret, time.Now())}})
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "Setup expired") {
		t.Errorf("foreign id: status %d %q", resp.StatusCode, body)
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); on {
		t.Error("enabled from another session")
	}
}

func TestDisable2FARequiresCode(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t) // before enrolment, so no TOTP step is consumed by login
	secret, _ := enableTOTP(t, e)
	for _, code := range []string{"", wrongCode(t, secret)} {
		resp, body := e.post(t, c, "/settings/2fa/disable", url.Values{"password": {e.password}, "code": {code}})
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Invalid credentials") {
			t.Fatalf("code %q: status %d %q", code, resp.StatusCode, body)
		}
		if strings.Contains(body, e.password) {
			t.Error("password echoed")
		}
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); !on {
		t.Fatal("disabled without a valid code")
	}
	// The step used at enrolment cannot be replayed.
	resp, body := e.post(t, c, "/settings/2fa/disable", url.Values{"password": {e.password}, "code": {codeAt(t, secret, time.Now().Add(-30*time.Second))}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old step accepted: %d %q", resp.StatusCode, body)
	}
	// Three failures so far; the limiter (5) is not tripped.
	resp, body = e.post(t, c, "/settings/2fa/disable", url.Values{"password": {e.password}, "code": {codeAt(t, secret, time.Now().Add(30*time.Second))}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Two-factor authentication is off.") {
		t.Fatalf("disable: status %d %q", resp.StatusCode, body)
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); on {
		t.Error("still enabled")
	}
	if rec := e.lastAudit(t); rec.Event != audit.TOTPDisabled {
		t.Errorf("audit = %+v", rec)
	}
}

func TestRegenerateRecoveryCodes(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	_, old := enableTOTP(t, e)
	resp, body := e.post(t, c, "/settings/2fa/recovery-codes", url.Values{"password": {"wrong password entirely"}, "code": {old[1]}})
	if resp.StatusCode != http.StatusUnauthorized || recoveryRe.MatchString(body) {
		t.Fatalf("wrong password: status %d %q", resp.StatusCode, body)
	}
	resp, body = e.post(t, c, "/settings/2fa/recovery-codes", url.Values{"password": {e.password}, "code": {old[0]}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("regenerate: status %d %q", resp.StatusCode, body)
	}
	codes := recoveryRe.FindAllStringSubmatch(body, -1)
	if len(codes) != 8 || slices.Contains(old, codes[0][1]) {
		t.Fatalf("codes = %v", codes)
	}
	if !slices.Contains(e.auditEvents(t), audit.RecoveryCodesRegenerated) {
		t.Errorf("events = %v", e.auditEvents(t))
	}
	if resp, _ := e.loginWith(t, e.client(t), e.password, old[2]); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old code still works: %d", resp.StatusCode)
	}
}

func TestRevokeOtherSession(t *testing.T) {
	e := newTestEnv(t)
	c1 := e.login(t)
	c2 := e.login(t)
	_, body := e.get(t, c1, "/settings")
	ids := map[string]bool{}
	for _, m := range revokeRe.FindAllStringSubmatch(body, -1) {
		ids[m[1]] = true
	}
	if len(ids) != 1 {
		t.Fatalf("want a revoke form for exactly one (other) session, got %d in %q", len(ids), body)
	}
	if !strings.Contains(body, "this session") {
		t.Error("current session not tagged")
	}
	var other string
	for id := range ids {
		other = id
	}

	resp, body := e.post(t, c1, "/settings/sessions/"+other+"/revoke", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: status %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.get(t, c2, "/"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("revoked session still works: %d", resp.StatusCode)
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.SessionRevoked || rec.Detail != other[:8] {
		t.Errorf("audit = %+v", rec)
	}

	if resp, _ := e.post(t, c1, "/settings/sessions/"+other+"/revoke", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown session: %d", resp.StatusCode)
	}
	var cur string
	sessions, err := e.app.Sessions.List(ctx)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %v, %v", sessions, err)
	}
	cur = sessions[0].IDHash
	resp, body = e.post(t, c1, "/settings/sessions/"+cur+"/revoke", nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Use Log out") {
		t.Errorf("revoke current: status %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.get(t, c1, "/"); resp.StatusCode != http.StatusOK {
		t.Errorf("current session gone: %d", resp.StatusCode)
	}
}

func TestBrowserSummary(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0":                                                                  "Firefox · Linux",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15":                   "Safari · macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                         "Chrome · Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0":               "Edge · Windows",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1": "Safari · iOS",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36":                   "Chrome · Android",
		"curl/8.5.0":         "curl · Other",
		"Go-http-client/1.1": "Other · Other",
		"":                   "Other · Other",
	}
	for ua, want := range cases {
		if got := browserSummary(ua); got != want {
			t.Errorf("browserSummary(%q) = %q, want %q", ua, got, want)
		}
	}
}

// keyringFixture seeds a project with a secret and a token, and returns the
// token plaintext.
func keyringFixture(t *testing.T, e *testEnv) string {
	t.Helper()
	p, err := e.app.Vault.CreateProject(ctx, "billing-api", []string{"prod"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := e.app.Vault.EnvironmentByName(ctx, p.ID, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.app.Vault.PutSecret(ctx, env.ID, "DATABASE_URL", "postgres://kept-value"); err != nil {
		t.Fatal(err)
	}
	plain, _, err := e.app.Tokens.Create(ctx, tokens.CreateParams{Name: "ci", EnvironmentID: env.ID, EnvLabel: "billing-api/prod"})
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func apiRead(t *testing.T, e *testEnv, tok string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/secrets?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// appendKey adds a fresh key line to the env's key file and returns the key.
func appendKey(t *testing.T, e *testEnv) *crypto.MasterKey {
	t.Helper()
	line := crypto.GenerateMasterKey()
	keys, err := crypto.ParseKeyring(line)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(e.app.Cfg.MasterKeyFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return keys[0]
}

func TestKeyringReloadAndRotate(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	tok := keyringFixture(t, e)
	ks, err := e.app.Vault.KeyringStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old := ks.Active
	next := appendKey(t, e)

	resp, body := e.post(t, c, "/settings/keyring/reload", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Available: <code>"+next.ShortID()+"</code>") {
		t.Fatalf("reload: status %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "Rotate to "+next.ShortID()) {
		t.Error("no rotate button")
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.KeyringReloaded || rec.Meta["ok"] != true || rec.Meta["keys"] != float64(2) {
		t.Errorf("reload audit = %+v", rec)
	}

	resp, body = e.post(t, c, "/settings/keyring/rotate", url.Values{"target": {next.Fingerprint()}, "password": {e.password}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate: status %d %q", resp.StatusCode, body)
	}
	for _, want := range []string{"Active key: <code>" + next.ShortID() + "</code>",
		"Key <code>" + old.ShortID() + "</code> is no longer used. Remove its line from master.keys and update your offline copy."} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %q", want, body)
		}
	}
	if strings.Contains(body, "Rotate to "+old.ShortID()) {
		t.Error("offers rotating back to the retired key")
	}
	if status, b := apiRead(t, e, tok); status != http.StatusOK || !strings.Contains(b, "postgres://kept-value") {
		t.Errorf("API after rotation: %d %q", status, b)
	}
	var rotated *audit.Record
	recs, _, err := e.app.Audit.List(ctx, audit.Filter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for i := range recs {
		if recs[i].Event == audit.MasterKeyRotated {
			rotated = &recs[i]
			break
		}
	}
	if rotated == nil || rotated.Meta["from"] != old.ShortID() || rotated.Meta["to"] != next.ShortID() {
		t.Errorf("rotated audit = %+v", rotated)
	}

	// The warning survives a fresh page load (derived from the audit log).
	if _, body := e.get(t, c, "/settings"); !strings.Contains(body, "Key <code>"+old.ShortID()+"</code> is no longer used.") {
		t.Error("warning missing on reload of the page")
	}
	// A second unused key makes rotation ambiguous.
	appendKey(t, e)
	if _, body := e.post(t, c, "/settings/keyring/reload", nil); !strings.Contains(body, "More than one unused key. Remove extras before rotating.") {
		t.Errorf("no ambiguity notice in %q", body)
	}
}

func TestRotateWrongPassword(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	tok := keyringFixture(t, e)
	ks, _ := e.app.Vault.KeyringStatus(ctx)
	old := ks.Active
	next := appendKey(t, e)
	if resp, body := e.post(t, c, "/settings/keyring/reload", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("reload: %d %q", resp.StatusCode, body)
	}
	for i := 0; i < 5; i++ {
		resp, body := e.post(t, c, "/settings/keyring/rotate", url.Values{"target": {next.Fingerprint()}, "password": {"wrong password entirely"}})
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Invalid credentials") {
			t.Fatalf("attempt %d: status %d %q", i+1, resp.StatusCode, body)
		}
	}
	ks, _ = e.app.Vault.KeyringStatus(ctx)
	if ks.Active.Fingerprint() != old.Fingerprint() {
		t.Fatal("active key changed")
	}
	// The failures count against the per-IP login limiter.
	resp, body := e.post(t, c, "/settings/keyring/rotate", url.Values{"target": {next.Fingerprint()}, "password": {e.password}})
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Too many failed attempts") {
		t.Errorf("locked rotate: status %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.loginWith(t, e.client(t), e.password, ""); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("login after rotate failures: %d, want 429", resp.StatusCode)
	}
	if !slices.Contains(e.auditEvents(t), audit.LoginLocked) {
		t.Errorf("no login.locked in %v", e.auditEvents(t))
	}
	ks, _ = e.app.Vault.KeyringStatus(ctx)
	if ks.Active.Fingerprint() != old.Fingerprint() {
		t.Fatal("active key changed while locked")
	}
	if status, _ := apiRead(t, e, tok); status != http.StatusOK {
		t.Errorf("API: %d", status)
	}
}

func TestRotateUnknownTarget(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	ks, _ := e.app.Vault.KeyringStatus(ctx)
	for _, target := range []string{"deadbeef", ks.Active.Fingerprint()} {
		resp, body := e.post(t, c, "/settings/keyring/rotate", url.Values{"target": {target}, "password": {e.password}})
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "not an available key") {
			t.Errorf("target %q: status %d %q", target, resp.StatusCode, body)
		}
	}
}

func TestKeyringReloadBadFileKeepsKeys(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	tok := keyringFixture(t, e)
	orig, err := os.ReadFile(e.app.Cfg.MasterKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	garbage := string(orig) + "this-is-not-a-key\n"
	if err := os.WriteFile(e.app.Cfg.MasterKeyFile, []byte(garbage), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, body := e.post(t, c, "/settings/keyring/reload", nil)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "keyring line 2") {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	if strings.Contains(body, strings.TrimSpace(string(orig))) {
		t.Error("key material in response")
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.KeyringReloaded || rec.Meta["ok"] != false || rec.Meta["keys"] != float64(1) {
		t.Errorf("audit = %+v", rec)
	}
	if status, b := apiRead(t, e, tok); status != http.StatusOK || !strings.Contains(b, "postgres://kept-value") {
		t.Errorf("API after bad reload: %d %q", status, b)
	}
}

func TestSettingsPostsRequireCSRF(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	for _, p := range []string{"/settings/password", "/settings/2fa/begin", "/settings/2fa/enable",
		"/settings/2fa/disable", "/settings/2fa/recovery-codes", "/settings/keyring/reload",
		"/settings/keyring/rotate", "/settings/sessions/abc/revoke"} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+p, strings.NewReader(""))
		req.Header.Set("Origin", e.srv.URL)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s without CSRF: %d", p, resp.StatusCode)
		}
	}
}

func TestSettingsHTMXErrorRetargets(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	e.get(t, c, "/settings")
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	form := url.Values{"current": {"not the password at all"}, "new": {"a brand new long passphrase"}, "confirm": {"a brand new long passphrase"}}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/settings/password", strings.NewReader(form.Encode()))
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", token)
	req.Header.Set("HX-Request", "true")
	resp, body := e.do(t, c, req)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Retarget") != "#main" {
		t.Errorf("status %d retarget %q", resp.StatusCode, resp.Header.Get("HX-Retarget"))
	}
	if strings.Contains(body, "<html") || !strings.Contains(body, "Current password is incorrect") {
		t.Errorf("body = %q", body)
	}
}

func TestKeyringEnvModeInstructions(t *testing.T) {
	e := newTestEnvWith(t, envOpts{envKey: true})
	c := e.login(t)
	_, body := e.get(t, c, "/settings")
	for _, want := range []string{"Add it to <code>ATHENA_MASTER_KEY</code>", "restart Athena", "Changing it needs a restart"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, ">Reload keyring</button>") || strings.Contains(body, "master.keys") {
		t.Errorf("file-mode controls in env mode: %q", body)
	}
}

func TestKeyringReloadWithoutActiveKeyRefused(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	tok := keyringFixture(t, e)
	ks, _ := e.app.Vault.KeyringStatus(ctx)
	active := ks.Active
	// The owner deletes the wrong line: only a new, unused key remains.
	if err := os.WriteFile(e.app.Cfg.MasterKeyFile, []byte(crypto.GenerateMasterKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, body := e.post(t, c, "/settings/keyring/reload", nil)
	want := "Keyring not reloaded: it does not contain the active key " + active.ShortID() + ". Put that key back in master.keys."
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, want) {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "Active key: <code>"+active.ShortID()+"</code>") {
		t.Error("active key no longer shown")
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.KeyringReloaded || rec.Meta["ok"] != false || rec.Meta["keys"] != float64(1) {
		t.Errorf("audit = %+v", rec)
	}
	if len(e.app.Ring.Keys()) != 1 || e.app.Ring.Keys()[0].Fingerprint() != active.Fingerprint() {
		t.Error("in-memory keyring replaced")
	}
	if status, b := apiRead(t, e, tok); status != http.StatusOK || !strings.Contains(b, "postgres://kept-value") {
		t.Errorf("API after refused reload: %d %q", status, b)
	}
}

func TestDisable2FAWithRecoveryCodeAudited(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	_, codes := enableTOTP(t, e)
	resp, body := e.post(t, c, "/settings/2fa/disable", url.Values{"password": {e.password}, "code": {codes[0]}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	evs := e.auditEvents(t)
	if !slices.Contains(evs, audit.RecoveryCodeUsed) || !slices.Contains(evs, audit.TOTPDisabled) {
		t.Errorf("events = %v", evs)
	}
	if on, _ := e.app.Admin.TOTPEnabled(ctx); on {
		t.Error("still enabled")
	}
}

func TestRotateWithActiveKeyMissingShowsBanner(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	ks, _ := e.app.Vault.KeyringStatus(ctx)
	active := ks.Active
	// Simulate a keyring that lost the active key (e.g. swapped by another
	// path) by reloading the raw keyring directly.
	next := crypto.GenerateMasterKey()
	if err := os.WriteFile(e.app.Cfg.MasterKeyFile, []byte(next+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.app.Ring.Reload(); err != nil {
		t.Fatal(err)
	}
	keys, _ := crypto.ParseKeyring(next)
	resp, body := e.post(t, c, "/settings/keyring/rotate", url.Values{"target": {keys[0].Fingerprint()}, "password": {e.password}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "The active key <code>"+active.ShortID()+"</code> is not in the keyring") {
		t.Errorf("status %d %q", resp.StatusCode, body)
	}
}
