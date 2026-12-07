package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"athena/internal/audit"
	"athena/internal/tokens"
)

var tokenRe = regexp.MustCompile(`ath_[0-9A-Za-z]{43}`)

func tokenForm(name string) url.Values {
	return url.Values{"name": {name}, "env": {"billing-api/dev"}, "expiry": {"90d"}}
}

// createToken posts the form and returns the plaintext from the banner.
func createToken(t *testing.T, e *testEnv, c *http.Client, name string) string {
	t.Helper()
	resp, body := e.post(t, c, "/tokens", tokenForm(name))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create token: %d %q", resp.StatusCode, body)
	}
	m := tokenRe.FindString(body)
	if m == "" {
		t.Fatalf("no plaintext in %q", body)
	}
	return m
}

func apiStatus(t *testing.T, e *testEnv, tok string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestCreateTokenShowsPlaintextOnce(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.post(t, c, "/tokens", tokenForm("gh-deploy"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	all := tokenRe.FindAllString(body, -1)
	plain := ""
	if len(all) > 0 {
		plain = all[0]
	}
	if plain == "" || strings.Count(body, plain) != 1 {
		t.Fatalf("plaintext count in create response: %d", strings.Count(body, plain))
	}
	if !strings.Contains(body, "Copy this token now. You won't see it again.") {
		t.Fatalf("missing banner copy: %q", body)
	}
	if ev := e.lastAudit(t); ev.Event != audit.TokenCreated || ev.Detail != plain[:12] ||
		strings.Contains(fmt.Sprint(ev.Meta), plain) || ev.Meta["env"] != "billing-api/dev" {
		t.Fatalf("audit: %+v", ev)
	}
	_, body = e.get(t, c, "/tokens")
	if strings.Contains(body, plain) {
		t.Fatal("plaintext shown again on GET /tokens")
	}
	if !strings.Contains(body, plain[:12]) || !strings.Contains(body, "gh-deploy") {
		t.Fatalf("list lacks prefix/name: %q", body)
	}
	if !strings.Contains(body, "Tokens can't be extended.") {
		t.Fatal("missing footnote")
	}
}

func TestCreatedTokenWorksAgainstAPI(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "A", "1")
	plain := createToken(t, e, c, "gh-deploy")
	if got := apiStatus(t, e, plain); got != http.StatusOK {
		t.Fatalf("api status %d", got)
	}
}

func tokenID(t *testing.T, e *testEnv, name string) int64 {
	t.Helper()
	all, err := e.app.Tokens.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range all {
		if tk.Name == name {
			return tk.ID
		}
	}
	t.Fatalf("token %q not found", name)
	return 0
}

func TestRevokeThenAPI401(t *testing.T) {
	e, c := secretsEnv(t)
	plain := createToken(t, e, c, "gh-deploy")
	id := tokenID(t, e, "gh-deploy")
	resp, body := e.post(t, c, fmt.Sprintf("/tokens/%d/revoke", id), nil)
	if resp.StatusCode >= 400 {
		t.Fatalf("revoke: %d %q", resp.StatusCode, body)
	}
	if ev := e.lastAudit(t); ev.Event != audit.TokenRevoked || ev.Meta["name"] != "gh-deploy" {
		t.Fatalf("audit %+v", ev)
	}
	if got := apiStatus(t, e, plain); got != http.StatusUnauthorized {
		t.Fatalf("api status %d", got)
	}
	// Now deletable.
	resp, body = e.post(t, c, fmt.Sprintf("/tokens/%d/delete", id), nil)
	if resp.StatusCode >= 400 {
		t.Fatalf("delete: %d %q", resp.StatusCode, body)
	}
	if ev := e.lastAudit(t); ev.Event != audit.TokenDeleted {
		t.Fatalf("audit %+v", ev)
	}
	if _, err := e.app.Tokens.Get(ctx, id); err == nil {
		t.Fatal("token still exists")
	}
}

func TestDeleteActiveTokenRefused(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	id := tokenID(t, e, "gh-deploy")
	resp, body := e.post(t, c, fmt.Sprintf("/tokens/%d/delete", id), nil)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, tokens.ErrStillActive.Error()) {
		t.Fatalf("delete active: %d %q", resp.StatusCode, body)
	}
	if _, err := e.app.Tokens.Get(ctx, id); err != nil {
		t.Fatal("token was deleted")
	}
}

func TestTokenName422(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.post(t, c, "/tokens", tokenForm("Bad Name"))
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "lowercase") {
		t.Fatalf("bad name: %d %q", resp.StatusCode, body)
	}
}

func TestTokenNameDuplicate422(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	resp, body := e.post(t, c, "/tokens", tokenForm("gh-deploy"))
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "A token named &#34;gh-deploy&#34; already exists.") {
		t.Fatalf("dup: %d %q", resp.StatusCode, body)
	}
	if strings.Contains(body, "<html") {
		t.Fatal("422 should be a dialog fragment")
	}
	if tokenRe.MatchString(body) {
		t.Fatal("plaintext in error response")
	}
}

func TestCustomExpiryPast422(t *testing.T) {
	e, c := secretsEnv(t)
	f := tokenForm("gh-deploy")
	f.Set("expiry", "custom")
	f.Set("custom_date", "2020-01-01")
	resp, body := e.post(t, c, "/tokens", f)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "must be in the future") {
		t.Fatalf("past expiry: %d %q", resp.StatusCode, body)
	}
	f = tokenForm("gh-deploy")
	f.Set("allowed_ips", "not-an-ip")
	resp, body = e.post(t, c, "/tokens", f)
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "not a valid IP") {
		t.Fatalf("bad ip: %d %q", resp.StatusCode, body)
	}
	f = tokenForm("gh-deploy")
	f.Set("env", "nope/dev")
	resp, _ = e.post(t, c, "/tokens", f)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown env: %d", resp.StatusCode)
	}
	if all, _ := e.app.Tokens.List(ctx); len(all) != 0 {
		t.Fatalf("tokens created despite errors: %d", len(all))
	}
}

func TestNewTokenDialogAndHints(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.get(t, c, "/tokens/new")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{
		`value="billing-api/dev"`, `value="billing-api/prod"`, `value="90d" checked`, `value="never"`,
		"Expires on ", "Leave empty for GitHub-hosted runners (their IPs change constantly).",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dialog lacks %q", want)
		}
	}
}

func TestSnippetsContainBaseURL(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	id := tokenID(t, e, "gh-deploy")
	for k, s := range snippets(e.srv.URL + "/") {
		if !strings.Contains(s, e.srv.URL+"/api/secrets") || strings.Contains(s, "ath_") || strings.Contains(s, "//api/") {
			t.Errorf("%s snippet bad: %s", k, s)
		}
	}
	if s := snippets(e.srv.URL)["github"]; !strings.Contains(s, "::add-mask::") || !strings.Contains(s, "GITHUB_ENV") ||
		!strings.Contains(s, "${{ secrets.ATHENA_TOKEN }}") {
		t.Errorf("github snippet: %s", s)
	}
	for _, tab := range []string{"github", "compose", "curl"} {
		resp, body := e.get(t, c, fmt.Sprintf("/tokens/%d/snippet?tab=%s", id, tab))
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, e.srv.URL+"/api/secrets") || tokenRe.MatchString(body) {
			t.Errorf("%s dialog: %d %q", tab, resp.StatusCode, body)
		}
	}
	_, body := e.get(t, c, fmt.Sprintf("/tokens/%d/snippet?tab=github", id))
	if !strings.Contains(body, "${{ secrets.ATHENA_TOKEN }}") || !strings.Contains(body, "Settings → Secrets → Actions → ATHENA_TOKEN") {
		t.Errorf("github tab: %q", body)
	}
	if resp, _ := e.get(t, c, "/tokens/99999/snippet"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown token snippet: %d", resp.StatusCode)
	}
}

// githubRunBody extracts and dedents the `run: |` block of the GitHub snippet.
func githubRunBody(t *testing.T, snippet string) string {
	t.Helper()
	_, rest, ok := strings.Cut(snippet, "  run: |\n")
	if !ok {
		t.Fatal("no run block")
	}
	var out []string
	for _, l := range strings.Split(rest, "\n") {
		if l != "" && !strings.HasPrefix(l, "    ") {
			break
		}
		out = append(out, strings.TrimPrefix(l, "    "))
	}
	return strings.Join(out, "\n") + "\n"
}

func TestGithubSnippetShell(t *testing.T) {
	for _, bin := range []string{"bash", "jq", "openssl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	pem := "-----BEGIN KEY-----\nMIIBVQIBADANBgkq\nhkiG9w0BAQEFAASC\n-----END KEY-----"
	keys := []string{"A_PEM", "B_PCT", "C_TRAIL", "D_PLAIN", "E_CR"}
	vals := map[string]string{
		"A_PEM": pem, "B_PCT": "50%0Aoff", "C_TRAIL": "line\n", "D_PLAIN": "hello world", "E_CR": "a\rb",
	}
	// Ordered JSON object so jq's iteration order matches `keys`.
	var sb strings.Builder
	sb.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			sb.WriteString(",")
		}
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(vals[k])
		sb.WriteString(string(kb) + ":" + string(vb))
	}
	sb.WriteString("}")

	dir := t.TempDir()
	fixture := filepath.Join(dir, "fixture.json")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(fixture, []byte(sb.String()), 0o600))
	bin := filepath.Join(dir, "bin")
	must(os.Mkdir(bin, 0o700))
	fakeCurl := `#!/bin/sh
case "$*" in
*"Bearer placeholder"*) ;;
*) echo "fake curl: missing bearer token: $*" >&2; exit 1;;
esac
case "$*" in
*"https://athena.example.com/api/secrets?format=json"*) ;;
*) echo "fake curl: unexpected URL: $*" >&2; exit 1;;
esac
cat "$FIXTURE"
`
	must(os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o700))
	ghEnv := filepath.Join(dir, "github_env")
	must(os.WriteFile(ghEnv, nil, 0o600))

	cmd := exec.Command("bash", "-c", githubRunBody(t, snippets("https://athena.example.com")["github"]))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FIXTURE="+fixture,
		"GITHUB_ENV="+ghEnv, "ATHENA_TOKEN=placeholder")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run: %v %s", err, stderr.String())
	}

	var wantMasks []string
	for _, k := range keys {
		for _, l := range strings.Split(vals[k], "\n") {
			if l != "" {
				l = strings.ReplaceAll(l, "%", "%25")
				l = strings.ReplaceAll(l, "\r", "%0D")
				wantMasks = append(wantMasks, "::add-mask::"+l)
			}
		}
	}
	if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); strings.Join(got, "|") != strings.Join(wantMasks, "|") {
		t.Errorf("masks:\n got %q\nwant %q", got, wantMasks)
	}

	// Parse GITHUB_ENV as the runner does: KEY<<DELIM, lines until DELIM, joined by \n.
	raw, _ := os.ReadFile(ghEnv)
	lines := strings.Split(string(raw), "\n")
	got := map[string]string{}
	for i := 0; i < len(lines); i++ {
		if lines[i] == "" {
			continue
		}
		k, delim, ok := strings.Cut(lines[i], "<<")
		if !ok {
			t.Fatalf("bad line %q", lines[i])
		}
		var body []string
		for i++; i < len(lines) && lines[i] != delim; i++ {
			body = append(body, lines[i])
		}
		if i == len(lines) {
			t.Fatalf("unterminated heredoc for %s", k)
		}
		got[k] = strings.Join(body, "\n")
	}
	for _, k := range keys {
		if got[k] != vals[k] {
			t.Errorf("%s: got %q want %q", k, got[k], vals[k])
		}
	}
	if len(got) != len(keys) {
		t.Errorf("got %d entries, want %d", len(got), len(keys))
	}
}

func TestStatusLabels(t *testing.T) {
	e, c := secretsEnv(t)
	envID := devEnvID(t, e)
	soon := time.Now().UTC().Add(6 * 24 * time.Hour)
	if _, _, err := e.app.Tokens.Create(ctx, tokens.CreateParams{Name: "soon", EnvironmentID: envID, EnvLabel: "billing-api/dev", ExpiresAt: &soon}); err != nil {
		t.Fatal(err)
	}
	_, _, err := e.app.Tokens.Create(ctx, tokens.CreateParams{Name: "old", EnvironmentID: envID, EnvLabel: "billing-api/dev"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.app.Tokens.Revoke(ctx, tokenID(t, e, "old"), "test"); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, c, "/tokens")
	if !strings.Contains(body, "expires in 6d") {
		t.Errorf("no 'expires in 6d': %q", body)
	}
	if !strings.Contains(body, "tag-revoked") || !strings.Contains(body, "/delete") {
		t.Errorf("revoked row lacks tag/Delete: %q", body)
	}
	if strings.Count(body, "/revoke") != 1 {
		t.Errorf("revoke should show only for the live token")
	}
}

func TestTokensRequireSessionAndCSRF(t *testing.T) {
	e, c := secretsEnv(t)
	anon := e.client(t)
	if resp, _ := e.get(t, anon, "/tokens"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("anon GET /tokens: %d", resp.StatusCode)
	}
	e.get(t, c, "/tokens")
	form := tokenForm("x")
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/tokens", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	if resp, _ := e.do(t, c, req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF: %d", resp.StatusCode)
	}
	if all, _ := e.app.Tokens.List(ctx); len(all) != 0 {
		t.Fatal("token created without CSRF")
	}
}

func TestCreateTokenHTMX(t *testing.T) {
	e, c := secretsEnv(t)
	e.get(t, c, "/")
	form := tokenForm("gh-deploy")
	form.Set("csrf_token", e.csrf[c])
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/tokens", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("HX-Request", "true")
	resp, body := e.do(t, c, req)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "<html") ||
		!strings.Contains(body, `id="dialog" hx-swap-oob="true"`) || !tokenRe.MatchString(body) {
		t.Fatalf("htmx create: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
}

func TestTokensPageShowsRenamedEnvironment(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	if resp, body := e.post(t, c, "/projects/billing-api/envs/dev/rename", url.Values{"new_name": {"development"}}); resp.StatusCode >= 400 {
		t.Fatalf("rename env: %d %q", resp.StatusCode, body)
	}
	if resp, body := e.post(t, c, "/projects/billing-api/rename", url.Values{"new_name": {"billing"}}); resp.StatusCode >= 400 {
		t.Fatalf("rename project: %d %q", resp.StatusCode, body)
	}
	_, body := e.get(t, c, "/tokens")
	if !strings.Contains(body, "billing/development") || strings.Contains(body, "billing-api/dev") {
		t.Fatalf("tokens page env label not updated: %q", body)
	}
	resp, _ := e.post(t, c, fmt.Sprintf("/tokens/%d/revoke", tokenID(t, e, "gh-deploy")), nil)
	if resp.StatusCode >= 400 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if ev := e.lastAudit(t); ev.Meta["env"] != "billing/development" || ev.Project != "billing" || ev.Environment != "development" {
		t.Fatalf("revoke audit: %+v", ev)
	}
}

func TestTokenCreatedAuditHasName(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	if ev := e.lastAudit(t); ev.Event != audit.TokenCreated || ev.Meta["name"] != "gh-deploy" {
		t.Fatalf("audit: %+v", ev)
	}
}

// shellRecipe returns the curl snippet from its format=shell line onwards.
func shellRecipe(t *testing.T) string {
	t.Helper()
	s := snippets("https://athena.example.com")["curl"]
	i := strings.Index(s, "format=shell")
	if i < 0 {
		t.Fatalf("no shell recipe in %q", s)
	}
	return s[strings.LastIndex(s[:i], "\n")+1:]
}

func TestCurlShellSnippetStopsOnFailure(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	run := func(curlBody string) (string, error) {
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\n"+curlBody), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-c", shellRecipe(t)+"echo \"REACHED A=$A\"\n")
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "ATHENA_TOKEN=placeholder")
		out, err := cmd.Output()
		return string(out), err
	}
	out, err := run("echo \"export A='1'\"\n")
	if err != nil || !strings.Contains(out, "REACHED A=1") {
		t.Fatalf("success path: %v %q", err, out)
	}
	out, err = run("echo 'curl: (22) The requested URL returned error: 401' >&2; exit 22\n")
	if err == nil || strings.Contains(out, "REACHED") {
		t.Fatalf("failure path continued: %v %q", err, out)
	}
}
