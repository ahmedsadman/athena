package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"athena/internal/app"
	"athena/internal/audit"
	"athena/internal/config"
	"athena/internal/crypto"
)

var ctx = context.Background()

const testPassword = "correct horse battery staple"

type testEnv struct {
	t        *testing.T
	srv      *httptest.Server
	app      *app.App
	password string

	mu   sync.Mutex
	csrf map[*http.Client]string // last CSRF token seen per client
}

type envOpts struct {
	secureCookies bool // InsecureCookies=false
	noPassword    bool // skip SetPassword
	envKey        bool // master key from ATHENA_MASTER_KEY instead of a file
}

func newTestEnv(t *testing.T) *testEnv { return newTestEnvWith(t, envOpts{}) }

func newTestEnvWith(t *testing.T, o envOpts) *testEnv {
	t.Helper()
	dir := t.TempDir()
	keyFile, keyEnv := filepath.Join(dir, "master.keys"), ""
	if o.envKey {
		keyFile, keyEnv = "", crypto.GenerateMasterKey()
	} else if err := os.WriteFile(keyFile, []byte(crypto.GenerateMasterKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Listen first so BaseURL can carry the server address; the handler is
	// installed before the server starts serving.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	base, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Listen:          "127.0.0.1:0",
		DataDir:         dir,
		MasterKeyFile:   keyFile,
		MasterKeyEnv:    keyEnv,
		BaseURL:         base,
		AuditRetention:  365 * 24 * time.Hour,
		SessionIdle:     30 * time.Minute,
		SessionMax:      12 * time.Hour,
		InsecureCookies: !o.secureCookies,
	}
	a, err := app.Open(ctx, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	h, err := NewFromApp(a)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	e := &testEnv{t: t, srv: srv, app: a, password: testPassword, csrf: map[*http.Client]string{}}
	if !o.noPassword {
		if err := a.Admin.SetPassword(ctx, testPassword); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// client returns a cookie-jar client that does not follow redirects.
func (e *testEnv) client(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// loginWith posts the login form (with Origin) and returns the response.
func (e *testEnv) loginWith(t *testing.T, c *http.Client, password, code string) (*http.Response, string) {
	t.Helper()
	form := url.Values{"password": {password}}
	if code != "" {
		form.Set("code", code)
	}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	return e.do(t, c, req)
}

// login returns a cookie-jar client that is logged in.
func (e *testEnv) login(t *testing.T) *http.Client {
	t.Helper()
	c := e.client(t)
	resp, body := e.loginWith(t, c, e.password, "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login: status %d location %q body %q", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if resp, body := e.get(t, c, "/"); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / after login: %d %q", resp.StatusCode, body)
	}
	return c
}

var csrfMeta = regexp.MustCompile(`<meta name="csrf-token" content="([^"]*)">`)

func (e *testEnv) do(t *testing.T, c *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if m := csrfMeta.FindStringSubmatch(body); m != nil && m[1] != "" {
		e.mu.Lock()
		e.csrf[c] = m[1]
		e.mu.Unlock()
	}
	return resp, body
}

func (e *testEnv) get(t *testing.T, c *http.Client, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e.do(t, c, req)
}

// post sends a form with Origin and the csrf_token scraped from the client's
// most recent page (fetching GET / first when none has been seen).
func (e *testEnv) post(t *testing.T, c *http.Client, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	if token == "" {
		e.get(t, c, "/")
		e.mu.Lock()
		token = e.csrf[c]
		e.mu.Unlock()
	}
	values := url.Values{}
	for k, v := range form {
		values[k] = append([]string(nil), v...)
	}
	values.Set("csrf_token", token)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	return e.do(t, c, req)
}

func (e *testEnv) lastAudit(t *testing.T) audit.Record {
	t.Helper()
	recs, _, err := e.app.Audit.List(ctx, audit.Filter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) == 0 {
		t.Fatal("audit log is empty")
	}
	return recs[0]
}

// auditEvents returns all logged event names, newest first.
func (e *testEnv) auditEvents(t *testing.T) []string {
	t.Helper()
	recs, _, err := e.app.Audit.List(ctx, audit.Filter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.Event)
	}
	return out
}
