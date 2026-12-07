package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"athena/internal/audit"
	"athena/internal/crypto"
	"athena/internal/dotenv"
	"athena/internal/ratelimit"
	"athena/internal/store"
	"athena/internal/tokens"
	"athena/internal/vault"
)

const pem = "-----BEGIN KEY-----\nabc def\n-----END KEY-----"

var ctx = context.Background()

type env struct {
	mux     *http.ServeMux
	tokens  *tokens.Service
	limiter *ratelimit.FailureLimiter
	audit   *audit.Logger
	vault   *vault.Vault
	st      *store.Store
	prodID  int64
	stagID  int64
	prodTok string
}

func setup(t *testing.T, maxFail int) *env {
	t.Helper()
	ring, err := crypto.NewEnvKeyring(crypto.GenerateMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "athena.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := store.EnsureActiveKey(ctx, st, ring); err != nil {
		t.Fatal(err)
	}
	v := vault.New(st, ring)
	p, err := v.CreateProject(ctx, "billing-api", []string{"staging", "prod"})
	if err != nil {
		t.Fatal(err)
	}
	prod, _ := v.EnvironmentByName(ctx, p.ID, "prod")
	stag, _ := v.EnvironmentByName(ctx, p.ID, "staging")
	for k, val := range map[string]string{"A": "1", "PEM": pem} {
		if _, err := v.PutSecret(ctx, prod.ID, k, val); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.PutSecret(ctx, stag.ID, "STAGING_ONLY", "zzz"); err != nil {
		t.Fatal(err)
	}
	ts := tokens.NewService(st)
	e := &env{tokens: ts, audit: audit.NewLogger(st), vault: v, st: st, prodID: prod.ID, stagID: stag.ID}
	e.prodTok, _ = e.mkToken(t, "ci", prod.ID, nil, nil)
	e.limiter = ratelimit.NewFailureLimiter(maxFail, time.Minute, time.Minute, time.Now)
	h := &Handler{Tokens: ts, Vault: v, Audit: e.audit, Limiter: e.limiter}
	e.mux = http.NewServeMux()
	h.Register(e.mux)
	return e
}

func (e *env) mkToken(t *testing.T, name string, envID int64, exp *time.Time, cidrs []netip.Prefix) (string, tokens.Token) {
	t.Helper()
	pt, tok, err := e.tokens.Create(ctx, tokens.CreateParams{Name: name, EnvironmentID: envID, EnvLabel: "billing-api/x", ExpiresAt: exp, AllowedCIDRs: cidrs})
	if err != nil {
		t.Fatal(err)
	}
	return pt, tok
}

func (e *env) get(path, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = "192.0.2.1:4000"
	r.Header.Set("User-Agent", "test-agent")
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func (e *env) last(t *testing.T) audit.Record {
	t.Helper()
	recs, _, err := e.audit.List(ctx, audit.Filter{Limit: 1})
	if err != nil || len(recs) == 0 {
		t.Fatalf("no audit records: %v", err)
	}
	return recs[0]
}

func TestSecretsDotenvDefault(t *testing.T) {
	e := setup(t, 10)
	w := e.get("/api/secrets", "Bearer "+e.prodTok)
	if w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("ct %q", ct)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no no-store")
	}
	got := dotenv.Parse(w.Body.Bytes()).Map()
	if !reflect.DeepEqual(got, map[string]string{"A": "1", "PEM": pem}) {
		t.Fatalf("got %v", got)
	}
}

func TestSecretsJSONAndShell(t *testing.T) {
	e := setup(t, 10)
	w := e.get("/api/secrets?format=json", "bearer  "+e.prodTok)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("json: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	var m map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m["PEM"] != pem || m["A"] != "1" {
		t.Fatalf("json body %q %v", w.Body.String(), err)
	}
	w = e.get("/api/secrets?format=shell", "Bearer "+e.prodTok)
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("shell: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.Contains(w.Body.String(), "export A=") {
		t.Fatalf("shell body %q", w.Body.String())
	}
}

func TestRejectionsAre401WithReasonAudited(t *testing.T) {
	e := setup(t, 100)
	past := time.Now().Add(-time.Hour)
	expTok, _ := e.mkToken(t, "old", e.prodID, nil, nil)
	_, err := e.st.DB.Exec(`UPDATE tokens SET expires_at = ? WHERE name = 'old'`, past.Unix())
	if err != nil {
		t.Fatal(err)
	}
	revTok, revT := e.mkToken(t, "rev", e.prodID, nil, nil)
	if err := e.tokens.Revoke(ctx, revT.ID, "test"); err != nil {
		t.Fatal(err)
	}
	ipTok, _ := e.mkToken(t, "ipx", e.prodID, nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	unknown := "ath_" + strings.Repeat("a", 43)

	cases := []struct {
		name, auth, reason, detail string
	}{
		{"missing", "", "unknown", ""},
		{"garbage", "Bearer garbage", "unknown", ""},
		{"wrong scheme", "Basic " + e.prodTok, "unknown", ""},
		{"unknown well-formed", "Bearer " + unknown, "unknown", unknown[:12]},
		{"expired", "Bearer " + expTok, "expired", expTok[:12]},
		{"revoked", "Bearer " + revTok, "revoked", revTok[:12]},
		{"ip", "Bearer " + ipTok, "ip_not_allowed", ipTok[:12]},
	}
	for _, c := range cases {
		w := e.get("/api/secrets", c.auth)
		if w.Code != 401 || strings.TrimSpace(w.Body.String()) != `{"error":"unauthorized"}` {
			t.Fatalf("%s: %d %q", c.name, w.Code, w.Body.String())
		}
		if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: headers %v", c.name, w.Header())
		}
		r := e.last(t)
		if r.Event != audit.TokenRejected || r.ActorType != audit.ActorAnonymous || r.ActorLabel != "" ||
			r.Detail != c.detail || r.Meta["reason"] != c.reason || r.IP != "192.0.2.1" || r.UserAgent != "test-agent" {
			t.Fatalf("%s: audit %+v", c.name, r)
		}
	}
}

func TestTokenScopedToOneEnvironment(t *testing.T) {
	e := setup(t, 10)
	for _, f := range []string{"dotenv", "json", "shell"} {
		w := e.get("/api/secrets?format="+f, "Bearer "+e.prodTok)
		if strings.Contains(w.Body.String(), "STAGING_ONLY") || strings.Contains(w.Body.String(), "zzz") {
			t.Fatalf("%s leaked staging", f)
		}
	}
	tok, _ := e.mkToken(t, "stag", e.stagID, nil, nil)
	w := e.get("/api/secrets?format=json", "Bearer "+tok)
	if !strings.Contains(w.Body.String(), "STAGING_ONLY") || strings.Contains(w.Body.String(), `"A"`) {
		t.Fatalf("staging body %q", w.Body.String())
	}
}

func TestInvalidFormat400(t *testing.T) {
	e := setup(t, 10)
	w := e.get("/api/secrets?format=xml", "Bearer "+e.prodTok)
	if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid format"}` ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %q %v", w.Code, w.Body.String(), w.Header())
	}
}

func TestReadAudited(t *testing.T) {
	e := setup(t, 10)
	e.get("/api/secrets?format=json", "Bearer "+e.prodTok)
	r := e.last(t)
	if r.Event != audit.SecretsRead || r.ActorType != audit.ActorToken || r.ActorLabel != "ci" ||
		r.Project != "billing-api" || r.Environment != "prod" || r.Meta["format"] != "json" {
		t.Fatalf("audit %+v", r)
	}
	if r.IP != "192.0.2.1" || r.UserAgent != "test-agent" {
		t.Fatalf("ip/ua %q %q", r.IP, r.UserAgent)
	}
	var meta, detail, label string
	if err := e.st.DB.QueryRow(`SELECT meta_json, detail, actor_label FROM audit_log WHERE event='secrets.read'`).Scan(&meta, &detail, &label); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{detail, label} {
		if strings.Contains(f, "abc def") || strings.Contains(f, "BEGIN KEY") || f == "1" {
			t.Fatalf("column leaks value: %q", f)
		}
	}
	if strings.Contains(meta, "abc def") || strings.Contains(meta, "BEGIN KEY") {
		t.Fatalf("meta leaks: %s", meta)
	}
}

func TestRateLimit429(t *testing.T) {
	e := setup(t, 3)
	for i := 0; i < 3; i++ {
		if w := e.get("/api/secrets", "Bearer nope"); w.Code != 401 {
			t.Fatalf("req %d: %d", i, w.Code)
		}
	}
	w := e.get("/api/secrets", "Bearer "+e.prodTok)
	if w.Code != 429 || strings.TrimSpace(w.Body.String()) != `{"error":"rate limited"}` || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	e.get("/api/secrets", "Bearer nope")
	recs, _, _ := e.audit.List(ctx, audit.Filter{Limit: 50})
	n, rej := 0, 0
	for _, r := range recs {
		switch r.Event {
		case audit.APIRateLimited:
			n++
		case audit.TokenRejected:
			rej++
		}
	}
	if n != 1 || rej != 3 {
		t.Fatalf("rate_limited=%d rejected=%d", n, rej)
	}
}

func TestUp(t *testing.T) {
	e := setup(t, 10)
	w := e.get("/up", "")
	if w.Code != 200 || w.Body.String() != "ok" || w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("%d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Type"))
	}
}

func TestAuditFailureReturns500WithoutValues(t *testing.T) {
	e := setup(t, 10)
	if _, err := e.st.DB.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	w := e.get("/api/secrets", "Bearer "+e.prodTok)
	if w.Code != 500 || strings.TrimSpace(w.Body.String()) != `{"error":"internal error"}` {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "abc def") || strings.Contains(w.Body.String(), "A=") {
		t.Fatal("body leaks values")
	}
}

func TestAuthenticateErrorIs500AndNotCounted(t *testing.T) {
	e := setup(t, 1)
	if _, err := e.st.DB.Exec(`DROP TABLE tokens`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		w := e.get("/api/secrets", "Bearer "+e.prodTok)
		if w.Code != 500 || strings.TrimSpace(w.Body.String()) != `{"error":"internal error"}` {
			t.Fatalf("req %d: %d %q", i, w.Code, w.Body.String())
		}
	}
	if e.limiter.Locked("192.0.2.1") {
		t.Fatal("db error counted against limiter")
	}
}

func TestHeadNotAuditedAs405(t *testing.T) {
	e := setup(t, 10)
	r := httptest.NewRequest("HEAD", "/api/secrets", nil)
	r.RemoteAddr = "192.0.2.1:4000"
	r.Header.Set("Authorization", "Bearer "+e.prodTok)
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	if w.Code != 405 || w.Header().Get("Allow") != "GET" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	var n int
	if err := e.st.DB.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("audit rows %d %v", n, err)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func TestServerErrorsAreLoggedWithoutSecrets(t *testing.T) {
	cases := []struct {
		name, drop, want string
	}{
		{"authenticate", "tokens", "api: authenticate token failed:"},
		{"load secrets", "secrets", "api: load secrets failed:"},
		{"audit", "audit_log", "api: audit secrets.read failed:"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t, 10)
			buf := captureLog(t)
			if _, err := e.st.DB.Exec(`DROP TABLE ` + c.drop); err != nil {
				t.Fatal(err)
			}
			if w := e.get("/api/secrets", "Bearer "+e.prodTok); w.Code != 500 {
				t.Fatalf("status %d", w.Code)
			}
			out := buf.String()
			if !strings.Contains(out, c.want) {
				t.Fatalf("log %q lacks %q", out, c.want)
			}
			if strings.Contains(out, e.prodTok) || strings.Contains(out, "abc def") {
				t.Fatalf("log leaks secrets: %q", out)
			}
		})
	}
}
