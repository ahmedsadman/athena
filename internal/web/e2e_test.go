package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
)

func TestEndToEnd(t *testing.T) {
	e := newTestEnv(t) // password set
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, prod")

	const prodPath = "/projects/billing-api/envs/prod"
	pem := "a\nb"
	_, body := e.post(t, c, prodPath+"/import", url.Values{"text": {"DATABASE_URL=postgres://x\nPEM=\"a\nb\""}})
	id := previewID(t, body)
	resp, body := e.post(t, c, prodPath+"/import/"+id+"/confirm", url.Values{"keys": {"DATABASE_URL", "PEM"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d %q", resp.StatusCode, body)
	}

	resp, body = e.post(t, c, "/tokens", url.Values{"name": {"ci"}, "env": {"billing-api/prod"}, "expiry": {"90d"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create token: %d %q", resp.StatusCode, body)
	}
	tok := tokenRe.FindString(body)
	if tok == "" {
		t.Fatalf("no token in %q", body)
	}

	fetch := func() (int, string) {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/secrets?format=json", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	status, got := fetch()
	if status != http.StatusOK {
		t.Fatalf("api: %d %q", status, got)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m["DATABASE_URL"] != "postgres://x" || m["PEM"] != pem {
		t.Fatalf("values = %q", m)
	}

	resp, body = e.post(t, c, "/tokens/"+strconv.FormatInt(tokenID(t, e, "ci"), 10)+"/revoke", nil)
	if resp.StatusCode >= 400 {
		t.Fatalf("revoke: %d %q", resp.StatusCode, body)
	}
	if status, _ := fetch(); status != http.StatusUnauthorized {
		t.Fatalf("after revoke: %d", status)
	}

	events := e.auditEvents(t)
	for _, want := range []string{"login.succeeded", "project.created", "env.imported", "token.created",
		"secrets.read", "token.rejected"} {
		if !slices.Contains(events, want) {
			t.Errorf("audit lacks %s: %v", want, events)
		}
	}
}
