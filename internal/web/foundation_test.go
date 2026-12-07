package web

import (
	"bytes"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"athena/internal/audit"
	"athena/internal/auth"
	"athena/ui"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const wantCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

const wantPermissionsPolicy = "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), " +
	"clipboard-read=(), clipboard-write=(self), display-capture=(), document-domain=(), encrypted-media=(), " +
	"fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), " +
	"picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()"

func checkSecurityHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy":   wantCSP,
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "same-origin",
		"Permissions-Policy":        wantPermissionsPolicy,
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s: %s = %q, want %q", label, k, got, v)
		}
	}
	if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("%s: CSP lacks frame-ancestors", label)
	}
}

func TestSecurityHeadersEverywhere(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	cases := []struct {
		method, path string
		status       int
		noStore      bool
	}{
		{"GET", "/login", 200, true},
		{"GET", "/up", 200, true},
		{"GET", "/static/athena.css", 200, false},
		{"GET", "/static/htmx.min.js", 200, false},
		{"GET", "/static/app.js", 200, false},
		{"GET", "/api/secrets", 401, true},
		{"GET", "/api/nope", 404, true},
		{"POST", "/api/secrets", 405, true},
		{"GET", "/no-such-page", 404, false},
		{"GET", "/", 303, true},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, e.srv.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := e.do(t, c, req)
		label := tc.method + " " + tc.path
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", label, resp.StatusCode, tc.status)
		}
		checkSecurityHeaders(t, label, resp.Header)
		if tc.noStore && resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", label, resp.Header.Get("Cache-Control"))
		}
	}
}

func TestStaticNoDirectoryListing(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	for _, p := range []string{"/static/", "/static"} {
		resp, body := e.get(t, c, p)
		if resp.StatusCode == http.StatusOK || strings.Contains(body, "athena.css") {
			t.Errorf("GET %s: status %d, listing exposed: %q", p, resp.StatusCode, body)
		}
	}
}

func TestUnauthenticatedRedirectsToLogin(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	resp, _ := e.get(t, c, "/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("GET /: status %d location %q, want 303 /login", resp.StatusCode, resp.Header.Get("Location"))
	}
	// htmx requests get an HX-Redirect instead of a redirect that would be swapped in.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/", nil)
	req.Header.Set("HX-Request", "true")
	resp, _ = e.do(t, c, req)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Redirect") != "/login" {
		t.Fatalf("htmx GET /: status %d HX-Redirect %q", resp.StatusCode, resp.Header.Get("HX-Redirect"))
	}
}

func TestNotSetUpMessage(t *testing.T) {
	e := newTestEnvWith(t, envOpts{noPassword: true})
	c := e.client(t)
	resp, body := e.get(t, c, "/login")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "athena set-password") || !strings.Contains(body, "Athena isn&#39;t set up yet") && !strings.Contains(body, "Athena isn't set up yet") {
		t.Errorf("missing not-set-up message: %q", body)
	}
	if strings.Contains(body, `type="password"`) {
		t.Errorf("password input rendered before setup: %q", body)
	}
	resp, _ = e.loginWith(t, c, "anything at all here", "")
	if resp.StatusCode == http.StatusSeeOther {
		t.Fatal("login succeeded before setup")
	}
}

// No referrer meta: the policy comes from the response header alone.
func TestLayoutHasNoReferrerMeta(t *testing.T) {
	e := newTestEnv(t)
	_, body := e.get(t, e.client(t), "/login")
	if strings.Contains(body, `name="referrer"`) {
		t.Fatalf("layout carries a referrer meta tag: %q", body)
	}
}

func TestLoginPageShowsCodeFieldOnlyWithTOTP(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	_, body := e.get(t, c, "/login")
	if !strings.Contains(body, `type="password"`) || strings.Contains(body, `name="code"`) {
		t.Fatalf("login page without TOTP: %q", body)
	}
	enableTOTP(t, e)
	_, body = e.get(t, c, "/login")
	if !strings.Contains(body, `name="code"`) {
		t.Fatalf("login page with TOTP lacks code field: %q", body)
	}
}

func TestLoginSuccessSetsCookieAndAudits(t *testing.T) {
	e := newTestEnvWith(t, envOpts{secureCookies: true})
	c := e.client(t)
	resp, body := e.loginWith(t, c, e.password, "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("status %d location %q body %q", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	var sc string
	for _, v := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(v, "__Host-athena_session=") {
			sc = v
		}
	}
	if sc == "" {
		t.Fatalf("no __Host-athena_session cookie: %q", resp.Header.Values("Set-Cookie"))
	}
	for _, attr := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, attr) {
			t.Errorf("cookie %q lacks %s", sc, attr)
		}
	}
	for _, bad := range []string{"Domain=", "Max-Age=", "Expires="} {
		if strings.Contains(sc, bad) {
			t.Errorf("cookie %q must not carry %s", sc, bad)
		}
	}
	rec := e.lastAudit(t)
	if rec.Event != audit.LoginSucceeded || rec.ActorType != audit.ActorAdmin || rec.IP != "127.0.0.1" {
		t.Errorf("audit = %+v", rec)
	}
}

func TestInsecureCookieName(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	resp, _ := e.loginWith(t, c, e.password, "")
	var sc string
	for _, v := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(v, "athena_session=") {
			sc = v
		}
	}
	if sc == "" || strings.Contains(sc, "Secure") || !strings.Contains(sc, "HttpOnly") {
		t.Fatalf("insecure-mode cookie = %q (all: %q)", sc, resp.Header.Values("Set-Cookie"))
	}
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wrongCode returns a six-digit code that is not valid for any accepted step.
func wrongCode(t *testing.T, secret string) string {
	t.Helper()
	now := time.Now()
	valid := map[string]bool{}
	for _, d := range []time.Duration{-60 * time.Second, -30 * time.Second, 0, 30 * time.Second, 60 * time.Second} {
		valid[codeAt(t, secret, now.Add(d))] = true
	}
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if !valid[c] {
			return c
		}
	}
}

func enableTOTP(t *testing.T, e *testEnv) (secret string, recovery []string) {
	t.Helper()
	secret, _, err := auth.GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err = e.app.Admin.EnableTOTP(ctx, secret, codeAt(t, secret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	return secret, recovery
}

func TestLoginFailureGenericMessage(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	resp, body := e.loginWith(t, c, "wrong password entirely", "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Invalid credentials") {
		t.Fatalf("wrong pw: status %d body %q", resp.StatusCode, body)
	}
	if rec := e.lastAudit(t); rec.Event != audit.LoginFailed || rec.ActorType != audit.ActorAnonymous {
		t.Errorf("audit = %+v", rec)
	}

	secret, _ := enableTOTP(t, e)
	bad := wrongCode(t, secret)
	r1, wrongPW := e.loginWith(t, c, "wrong password entirely", bad)
	r2, wrongCodeBody := e.loginWith(t, c, e.password, bad)
	if r1.StatusCode != http.StatusUnauthorized || r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("statuses %d / %d, want 401", r1.StatusCode, r2.StatusCode)
	}
	if wrongPW != wrongCodeBody {
		t.Errorf("wrong-password and wrong-code responses differ:\n%s\n---\n%s", wrongPW, wrongCodeBody)
	}
	if !strings.Contains(wrongCodeBody, "Invalid credentials") {
		t.Errorf("missing generic message: %q", wrongCodeBody)
	}
	// Submitted password must never be echoed back.
	if strings.Contains(wrongCodeBody, e.password) {
		t.Error("password echoed in response")
	}
}

func TestLoginWithTOTPAndRecoveryCode(t *testing.T) {
	e := newTestEnv(t)
	_, recovery := enableTOTP(t, e)
	c := e.client(t)
	resp, body := e.loginWith(t, c, e.password, recovery[0])
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery login: status %d body %q", resp.StatusCode, body)
	}
	evs := e.auditEvents(t)
	if !slices.Contains(evs, audit.RecoveryCodeUsed) || !slices.Contains(evs, audit.LoginSucceeded) {
		t.Errorf("events = %v", evs)
	}
}

func TestLoginLockoutAfterFive(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	for i := 0; i < 5; i++ {
		resp, _ := e.loginWith(t, c, "wrong password entirely", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d", i+1, resp.StatusCode)
		}
	}
	resp, body := e.loginWith(t, c, e.password, "")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th attempt: status %d, want 429", resp.StatusCode)
	}
	if !strings.Contains(body, "Too many failed attempts. Try again in 15 minutes.") {
		t.Errorf("body = %q", body)
	}
	if !slices.Contains(e.auditEvents(t), audit.LoginLocked) {
		t.Errorf("no login.locked in %v", e.auditEvents(t))
	}
}

func TestPostWithoutOriginRejected(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	form := url.Values{"csrf_token": {token}}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ := e.do(t, c, req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no Origin: status %d, want 403", resp.StatusCode)
	}
	// Foreign origin is rejected too, including on the public login form.
	req, _ = http.NewRequest(http.MethodPost, e.srv.URL+"/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Origin: status %d, want 403", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, e.srv.URL+"/login", strings.NewReader("password=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login without Origin: status %d, want 403", resp.StatusCode)
	}
	// Session still alive.
	if resp, _ := e.get(t, c, "/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("session ended by rejected POST: %d", resp.StatusCode)
	}
}

func TestRefererFallbackAccepted(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	form := url.Values{"csrf_token": {token}}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", e.srv.URL+"x.evil.example/")
	if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("lookalike Referer: status %d, want 403", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, e.srv.URL+"/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", e.srv.URL+"/")
	if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("same-origin Referer: status %d, want 303", resp.StatusCode)
	}
}

func TestPostWithoutCSRFRejected(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	for _, token := range []string{"", "not-the-token"} {
		form := url.Values{}
		if token != "" {
			form.Set("csrf_token", token)
		}
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/logout", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", e.srv.URL)
		resp, body := e.do(t, c, req)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("token %q: status %d, want 403", token, resp.StatusCode)
		}
		if !strings.Contains(body, "Request blocked (CSRF check failed). Reload the page.") {
			t.Errorf("body = %q", body)
		}
	}
}

func TestCSRFHeaderAccepted(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	// htmx sends the token as a header; the logout answer is an HX-Redirect
	// (a 303 would be followed by XHR and swapped into the page).
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/logout", nil)
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("X-CSRF-Token", token)
	req.Header.Set("HX-Request", "true")
	resp, body := e.do(t, c, req)
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("HX-Redirect") != "/login" {
		t.Fatalf("header token: status %d HX-Redirect %q body %q", resp.StatusCode, resp.Header.Get("HX-Redirect"), body)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, _ := e.post(t, c, "/logout", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if rec := e.lastAudit(t); rec.Event != audit.Logout || rec.ActorType != audit.ActorAdmin {
		t.Errorf("audit = %+v", rec)
	}
	if resp, _ := e.get(t, c, "/"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET / after logout: %d", resp.StatusCode)
	}
	sessions, err := e.app.Sessions.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("%d sessions remain", len(sessions))
	}
}

func TestAuthenticatedNoStore(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, body := e.get(t, c, "/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	checkSecurityHeaders(t, "GET /", resp.Header)
	for _, want := range []string{
		`<meta name="csrf-token" content="`,
		`<meta name="htmx-config" content='{"allowEval":false,"includeIndicatorStyles":false,"allowScriptTags":false,"selfRequestsOnly":true}'>`,
		`hx-headers='{"X-CSRF-Token":"`,
		`<div id="dialog"></div>`,
		`name="csrf_token"`,
		`/static/htmx.min.js`,
		`/static/app.js`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("layout lacks %q", want)
		}
	}
}

func TestHXRequestRendersContentOnly(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/", nil)
	req.Header.Set("HX-Request", "true")
	resp, body := e.do(t, c, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.Contains(body, "<html") || strings.Contains(body, "<head") {
		t.Errorf("htmx response contains the layout: %q", body)
	}
	_, full := e.get(t, c, "/")
	if !strings.Contains(full, "<html") || !strings.Contains(full, strings.TrimSpace(body)) {
		t.Errorf("full page does not wrap the content fragment")
	}
}

var (
	scriptTag = regexp.MustCompile(`(?i)<script\b[^>]*>`)
	styleTag  = regexp.MustCompile(`(?i)<style\b`)
	styleAttr = regexp.MustCompile(`(?i)\sstyle\s*=`)
	onAttr    = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
)

func TestNoInlineScriptsOrStyles(t *testing.T) {
	n := 0
	err := fs.WalkDir(ui.Templates, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := fs.ReadFile(ui.Templates, path)
		if err != nil {
			return err
		}
		s := string(b)
		for _, tag := range scriptTag.FindAllString(s, -1) {
			if !strings.Contains(tag, " src=") {
				t.Errorf("%s: inline script %q", path, tag)
			}
		}
		if styleTag.MatchString(s) {
			t.Errorf("%s: <style> element", path)
		}
		if styleAttr.MatchString(s) {
			t.Errorf("%s: style= attribute", path)
		}
		if strings.Contains(strings.ToLower(s), "hx-on") {
			t.Errorf("%s: hx-on attribute", path)
		}
		if onAttr.MatchString(s) {
			t.Errorf("%s: inline event handler", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no templates found")
	}
}

func TestTemplatesCoverSubdirectories(t *testing.T) {
	fsys := fstest.MapFS{
		"templates/layout.html":           {Data: []byte(`{{define "layout"}}<html>{{template "content" .}}</html>{{end}}`)},
		"templates/page.html":             {Data: []byte(`{{define "content"}}page {{template "row" .Data}}{{end}}`)},
		"templates/partials/row.html":     {Data: []byte(`{{define "row"}}<tr>{{.}}</tr>{{end}}`)},
		"templates/dialogs/confirm.html":  {Data: []byte(`{{define "confirm"}}<div class="dialog" data-csrf="{{.CSRF}}">{{.Data}}</div>{{end}}`)},
		"templates/nested/deep/page.html": {Data: []byte(`{{define "content"}}deep{{end}}`)},
	}
	tpl, err := parseTemplates(fsys)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t)
	s := &server{app: e.app, pages: tpl}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s.render(rec, req, http.StatusOK, "page", "<x>")
	if got := rec.Body.String(); got != "<html>page <tr>&lt;x&gt;</tr></html>" {
		t.Errorf("page = %q", got)
	}
	rec = httptest.NewRecorder()
	s.render(rec, req, http.StatusOK, "nested/deep/page", nil)
	if got := rec.Body.String(); got != "<html>deep</html>" {
		t.Errorf("nested page = %q", got)
	}
	rec = httptest.NewRecorder()
	s.renderFragment(rec, req, http.StatusUnprocessableEntity, "confirm", "sure?")
	if rec.Code != http.StatusUnprocessableEntity || rec.Body.String() != `<div class="dialog" data-csrf="">sure?</div>` {
		t.Errorf("fragment = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestTemplatesRequireContent(t *testing.T) {
	fsys := fstest.MapFS{
		"templates/layout.html": {Data: []byte(`{{define "layout"}}{{template "content" .}}{{end}}`)},
		"templates/broken.html": {Data: []byte(`no content block`)},
	}
	if _, err := parseTemplates(fsys); err == nil {
		t.Fatal("page without content block accepted")
	}
}

func TestConcurrentLoginAttemptsCannotBypassLockout(t *testing.T) {
	e := newTestEnv(t)
	const n = 20
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := e.client(t)
			<-start
			resp, _ := e.loginWith(t, c, "wrong password entirely", "")
			statuses <- resp.StatusCode
		}()
	}
	close(start)
	wg.Wait()
	close(statuses)
	for s := range statuses {
		if s != http.StatusUnauthorized && s != http.StatusTooManyRequests {
			t.Errorf("concurrent attempt: status %d", s)
		}
	}
	failed := 0
	for _, ev := range e.auditEvents(t) {
		if ev == audit.LoginFailed {
			failed++
		}
	}
	if failed > 5 {
		t.Errorf("%d login.failed audits from one IP, want at most 5", failed)
	}
	// Top up to the lockout threshold sequentially, then the right password is refused.
	for i := failed; i < 5; i++ {
		e.loginWith(t, e.client(t), "wrong password entirely", "")
	}
	if resp, body := e.loginWith(t, e.client(t), e.password, ""); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("correct password after burst: status %d body %q", resp.StatusCode, body)
	}
}

func TestHandleFailsClosedForNonReadPatterns(t *testing.T) {
	e := newTestEnv(t)
	s := &server{app: e.app, cookieName: "athena_session", origin: e.srv.URL}
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }
	s.handle(mux, "GET /read", ok)
	s.handle(mux, "PUT /put", ok)
	s.handle(mux, "DELETE /del", ok)
	s.handle(mux, "/any", ok)

	cookie, sess, err := e.app.Sessions.Create(ctx, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	serve := func(method, path string, origin, token bool) int {
		req := httptest.NewRequest(method, e.srv.URL+path, nil)
		req.AddCookie(&http.Cookie{Name: "athena_session", Value: cookie})
		if origin {
			req.Header.Set("Origin", e.srv.URL)
		}
		if token {
			req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := serve("GET", "/read", false, false); got != http.StatusTeapot {
		t.Errorf("GET /read: %d, want handler", got)
	}
	for _, c := range []struct{ method, path string }{{"PUT", "/put"}, {"DELETE", "/del"}, {"POST", "/any"}, {"PATCH", "/any"}} {
		if got := serve(c.method, c.path, false, true); got != http.StatusForbidden {
			t.Errorf("%s %s without Origin: %d, want 403", c.method, c.path, got)
		}
		if got := serve(c.method, c.path, true, false); got != http.StatusForbidden {
			t.Errorf("%s %s without CSRF token: %d, want 403", c.method, c.path, got)
		}
		if got := serve(c.method, c.path, true, true); got != http.StatusTeapot {
			t.Errorf("%s %s with Origin and token: %d, want handler", c.method, c.path, got)
		}
	}
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestForwardedForWithoutTrustedProxiesWarnsOnce(t *testing.T) {
	e := newTestEnv(t)
	buf := captureLog(t)
	for i := 0; i < 3; i++ {
		req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/up", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if n := strings.Count(buf.String(), "X-Forwarded-For received but ATHENA_TRUSTED_PROXIES is empty"); n != 1 {
		t.Fatalf("warnings = %d, log %q", n, buf.String())
	}
	if strings.Contains(buf.String(), "198.51.100.7") {
		t.Fatal("warning echoes the forwarded address")
	}
}

func TestBaseURLCookieWarning(t *testing.T) {
	cases := []struct {
		raw      string
		insecure bool
		warn     bool
	}{
		{"http://athena.example.com", false, true},
		{"http://192.0.2.10:8080", false, true},
		{"http://athena.example.com", true, false},
		{"https://athena.example.com", false, false},
		{"http://localhost:8080", false, false},
		{"http://app.localhost", false, false},
		{"http://127.0.0.1:8080", false, false},
		{"http://[::1]:8080", false, false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		got := baseURLCookieWarning(u, c.insecure)
		if (got != "") != c.warn {
			t.Errorf("%s insecure=%v: warning %q", c.raw, c.insecure, got)
		}
		if got != "" && !strings.Contains(got, "ATHENA_BASE_URL") {
			t.Errorf("%s: warning lacks variable name: %q", c.raw, got)
		}
	}
}
