package web

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"athena/internal/dotenv"
)

var importID = regexp.MustCompile(`/import/([A-Za-z0-9_-]+)/confirm`)

func seedDev(t *testing.T, e *testEnv, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		if _, err := e.app.Vault.PutSecret(ctx, devEnvID(t, e), k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func previewID(t *testing.T, body string) string {
	t.Helper()
	m := importID.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no import id in %q", body)
	}
	return m[1]
}

func TestImportPreviewNoValues(t *testing.T) {
	e, c := secretsEnv(t)
	seedDev(t, e, map[string]string{"A": "1", "B": "2"})
	resp, body := e.post(t, c, secP+"/import", url.Values{"text": {"A=1\nB=changed-VAL\nC=new-VAL"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %q", resp.StatusCode, body)
	}
	for _, want := range []string{"Import into billing-api / dev", "From pasted text", "3 keys found",
		"Nothing is saved until you confirm.", "Keys already in dev but missing from the file are left alone.",
		"Import 2 selected", `name="keys" value="C" checked`, `name="keys" value="B" checked`,
		"stored literally"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %q", want, body)
		}
	}
	for _, s := range []string{"changed-VAL", "new-VAL"} {
		if strings.Contains(body, s) {
			t.Errorf("body contains value %q", s)
		}
	}
	for _, tag := range []string{"tag-new", "tag-changed", "tag-unchanged"} {
		if !strings.Contains(body, tag) {
			t.Errorf("missing %s", tag)
		}
	}
	if strings.Contains(body, `value="A"`) {
		t.Error("unchanged key has a checkbox")
	}
}

// A max-size upload is parsed in memory: no temp file, so the read-only root
// filesystem (with no writable TMPDIR) is never a problem.
func TestImportMaxSizeUploadNeedsNoTempFile(t *testing.T) {
	e, c := secretsEnv(t)
	t.Setenv("TMPDIR", t.TempDir()+"/does-not-exist")
	content := "A=" + strings.Repeat("x", maxImportBytes-3) + "\n"
	resp, body := multipartUpload(t, e, c, secP+"/import", "max.env", content)
	if strings.Contains(body, "Could not read the upload.") || resp.StatusCode >= 500 {
		t.Fatalf("status %d: max-size upload needed a temp file", resp.StatusCode)
	}
	// One byte over: still parsed in memory, so the user gets the size error.
	_, body = multipartUpload(t, e, c, secP+"/import", "big.env", content+"x")
	if !strings.Contains(body, "The file is too large (max 1 MiB).") {
		t.Fatalf("oversized upload not reported as too large: %q", body)
	}
}

func TestImportConfirmSubset(t *testing.T) {
	e, c := secretsEnv(t)
	seedDev(t, e, map[string]string{"B": "2"})
	_, body := e.post(t, c, secP+"/import", url.Values{"text": {"B=changed\nC=new"}})
	id := previewID(t, body)
	resp, body := e.post(t, c, secP+"/import/"+id+"/confirm",
		url.Values{"keys": {"C", "NOT_IN_IMPORT"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != secP {
		t.Fatalf("confirm: %d %q %q", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	all, err := e.app.Vault.GetAll(ctx, devEnvID(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if all["C"] != "new" || all["B"] != "2" || len(all) != 2 {
		t.Fatalf("got %v", all)
	}
	r := e.lastAudit(t)
	if r.Event != "env.imported" || fmt.Sprint(r.Meta["created"]) != "[C]" {
		t.Fatalf("audit %+v", r)
	}
	if resp, _ := e.post(t, c, secP+"/import/"+id+"/confirm", url.Values{"keys": {"B"}}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("reuse: %d", resp.StatusCode)
	}
}

func TestImportConfirmNothingSelected(t *testing.T) {
	e, c := secretsEnv(t)
	_, body := e.post(t, c, secP+"/import", url.Values{"text": {"C=new"}})
	id := previewID(t, body)
	resp, body := e.post(t, c, secP+"/import/"+id+"/confirm", url.Values{})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Select at least one key") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestImportCompare(t *testing.T) {
	e, c := secretsEnv(t)
	seedDev(t, e, map[string]string{"B": "old-VAL"})
	_, body := e.post(t, c, secP+"/import", url.Values{"text": {"B=new-VAL"}})
	id := previewID(t, body)
	resp, body := e.post(t, c, secP+"/import/"+id+"/compare/B", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "old-VAL") || !strings.Contains(body, "new-VAL") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	r := e.lastAudit(t)
	if r.Event != "secret.revealed" || r.Meta["via"] != "compare" || r.Detail != "B" {
		t.Fatalf("audit %+v", r)
	}
	if resp, _ := e.post(t, c, secP+"/import/"+id+"/compare/ZZ", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown key: %d", resp.StatusCode)
	}
}

func TestImportLineErrors422(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.post(t, c, secP+"/import", url.Values{"text": {"GOOD=1\nbad-key=2"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Line 2:") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func multipartUpload(t *testing.T, e *testEnv, c *http.Client, path, filename, content string) (*http.Response, string) {
	t.Helper()
	e.get(t, c, "/")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte(content))
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", e.srv.URL)
	e.mu.Lock()
	req.Header.Set("X-CSRF-Token", e.csrf[c])
	e.mu.Unlock()
	req.Header.Set("HX-Request", "true")
	return e.do(t, c, req)
}

func TestImportFileUpload(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := multipartUpload(t, e, c, secP+"/import", "prod.env", "\xEF\xBB\xBFA=1\r\nB=2\r\n")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "From prod.env") || !strings.Contains(body, "2 keys found") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestImportTooLarge(t *testing.T) {
	e, c := secretsEnv(t)
	var b strings.Builder
	for i := 0; i < 1001; i++ {
		fmt.Fprintf(&b, "K%d=v\n", i)
	}
	resp, body := e.post(t, c, secP+"/import", url.Values{"text": {b.String()}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "1000") {
		t.Fatalf("keys: %d %q", resp.StatusCode, body)
	}
	resp, _ = multipartUpload(t, e, c, secP+"/import", "big.env", "A="+strings.Repeat("x", 1100*1024))
	if resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("big: %d", resp.StatusCode)
	}
	resp, _ = e.post(t, c, secP+"/import", url.Values{"text": {"A=" + strings.Repeat("x", 1100*1024)}})
	// Token as a form field: the route body cap trips inside requireCSRF.
	if resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusUnprocessableEntity && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("big text: %d", resp.StatusCode)
	}
}

func TestImportExpiredOrForeignID(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.post(t, c, secP+"/import/nope/confirm", url.Values{"keys": {"A"}})
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "Import expired, upload again") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	_, body = e.post(t, c, secP+"/import", url.Values{"text": {"A=1"}})
	id := previewID(t, body)
	c2 := e.client(t)
	if resp, _ := e.loginWith(t, c2, testPassword, ""); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	e.get(t, c2, secP)
	resp, _ = e.post(t, c2, secP+"/import/"+id+"/confirm", url.Values{"keys": {"A"}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign session: %d", resp.StatusCode)
	}
	// Same session, other environment.
	resp, _ = e.post(t, c, "/projects/billing-api/envs/prod/import/"+id+"/confirm", url.Values{"keys": {"A"}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other env: %d", resp.StatusCode)
	}
}

func TestExport(t *testing.T) {
	e, c := secretsEnv(t)
	want := map[string]string{"A": "1", "B": "two words", "C": "multi\nline"}
	seedDev(t, e, want)
	resp, body := e.post(t, c, secP+"/export", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="billing-api-dev.env"` {
		t.Fatalf("disposition %q", got)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("type %q", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("not no-store")
	}
	res := dotenv.Parse([]byte(body))
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	got := res.Map()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: %q", k, got[k])
		}
	}
	if r := e.lastAudit(t); r.Event != "env.exported" {
		t.Fatalf("audit %+v", r)
	}
}

func TestCopyIntoEmptyOnly(t *testing.T) {
	e, c := secretsEnv(t)
	seedDev(t, e, map[string]string{"A": "1"})
	if resp, _ := e.get(t, c, "/projects/billing-api/envs/prod/copy"); resp.StatusCode != http.StatusOK {
		t.Fatalf("empty: %d", resp.StatusCode)
	}
	_, body := e.get(t, c, "/projects/billing-api/envs/prod/copy")
	if !strings.Contains(body, `value="billing-api/dev"`) || strings.Contains(body, `value="billing-api/prod"`) {
		t.Fatalf("options %q", body)
	}
	if resp, _ := e.get(t, c, secP+"/copy"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("non-empty GET: %d", resp.StatusCode)
	}
	if resp, _ := e.post(t, c, secP+"/copy", url.Values{"from": {"billing-api/prod"}}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("non-empty POST: %d", resp.StatusCode)
	}
	if resp, _ := e.post(t, c, "/projects/billing-api/envs/prod/copy", url.Values{"from": {"nope/x"}}); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad source: %d", resp.StatusCode)
	}
	resp, body := e.post(t, c, "/projects/billing-api/envs/prod/copy", url.Values{"from": {"billing-api/dev"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing-api/envs/prod" {
		t.Fatalf("copy: %d %q", resp.StatusCode, body)
	}
	r := e.lastAudit(t)
	if r.Event != "environment.copied" || r.Meta["from"] != "billing-api/dev" {
		t.Fatalf("audit %+v", r)
	}
	p, _ := e.app.Vault.ProjectByName(ctx, "billing-api")
	prod, _ := e.app.Vault.EnvironmentByName(ctx, p.ID, "prod")
	if got, _ := e.app.Vault.GetAll(ctx, prod.ID); got["A"] != "1" {
		t.Fatalf("got %v", got)
	}
}

func TestImportBodyLimitFormCSRF(t *testing.T) {
	e, c := secretsEnv(t)
	e.get(t, c, secP)
	e.mu.Lock()
	token := e.csrf[c]
	e.mu.Unlock()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf_token", token)
	fw, _ := mw.CreateFormFile("file", "big.env")
	fw.Write([]byte("A=" + strings.Repeat("x", 1500*1024)))
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+secP+"/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", e.srv.URL)
	resp, _ := e.do(t, c, req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusUnprocessableEntity && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if all, _ := e.app.Vault.GetAll(ctx, devEnvID(t, e)); len(all) != 0 {
		t.Fatal("imported")
	}
}

func TestImportHTMXErrorsVisible(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := multipartUpload(t, e, c, secP+"/import", "big.env", "A="+strings.Repeat("x", 1100*1024))
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "too large") {
		t.Fatalf("big htmx: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+secP+"/import/nope/confirm", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("HX-Request", "true")
	e.mu.Lock()
	req.Header.Set("X-CSRF-Token", e.csrf[c])
	e.mu.Unlock()
	resp, body = e.do(t, c, req)
	if resp.StatusCode != http.StatusNotFound || resp.Header.Get("HX-Retarget") != "#main" ||
		!strings.Contains(body, "Import expired, upload again") {
		t.Fatalf("gone htmx: %d %q %v", resp.StatusCode, body, resp.Header)
	}
}
