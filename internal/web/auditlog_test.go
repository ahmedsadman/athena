package web

import (
	"fmt"
	"strings"
	"testing"

	"athena/internal/audit"
)

func seedAudit(t *testing.T, e *testEnv, en audit.Entry) {
	t.Helper()
	if en.ActorType == "" {
		en.ActorType = audit.ActorAdmin
	}
	if err := e.app.Audit.Log(ctx, nil, en); err != nil {
		t.Fatal(err)
	}
}

func TestAuditListAndFilters(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	seedAudit(t, e, audit.Entry{Event: audit.SecretCreated, Project: "billing-api", Environment: "prod", Detail: "STRIPE_KEY", IP: "203.0.113.9"})
	seedAudit(t, e, audit.Entry{Event: audit.SecretCreated, Project: "other", Environment: "dev", Detail: "OTHER_KEY"})
	seedAudit(t, e, audit.Entry{ActorType: audit.ActorToken, ActorLabel: "gh-ci", Event: audit.SecretsRead, Project: "billing-api"})
	seedAudit(t, e, audit.Entry{ActorType: audit.ActorAnonymous, Event: audit.LoginFailed})

	resp, body := e.get(t, c, "/audit")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{"you", "token gh-ci", "unknown", "billing-api / prod", "secret.created STRIPE_KEY",
		" UTC<", "Never contains secret values, only key names.", "Projects &amp; environments"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(body, `hx-get="/audit"`) || !strings.Contains(body, `hx-trigger="change"`) {
		t.Error("filters not wired for htmx")
	}

	_, body = e.get(t, c, "/audit?project=billing-api&area=secrets")
	if n := strings.Count(body, "data-audit-row"); n != 1 {
		t.Errorf("project+area rows = %d, want 1", n)
	}
	if strings.Contains(body, "OTHER_KEY") {
		t.Error("other project leaked into filter")
	}

	_, body = e.get(t, c, "/audit?area=auth")
	if n := strings.Count(body, "data-audit-row"); n < 2 || strings.Contains(body, "secret.created") {
		t.Errorf("auth area wrong: rows=%d", n)
	}
	if !strings.Contains(body, "login.succeeded") {
		t.Error("login row missing")
	}

	// Unknown values degrade to unfiltered rather than failing.
	resp, body = e.get(t, c, "/audit?project=nope&area=bogus&page=-3")
	if resp.StatusCode != 200 || !strings.Contains(body, "secret.created") {
		t.Errorf("bad params: status %d", resp.StatusCode)
	}
}

func TestAuditFailureHighlight(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	seedAudit(t, e, audit.Entry{ActorType: audit.ActorAnonymous, Event: audit.LoginFailed})
	_, body := e.get(t, c, "/audit?area=auth")
	if !strings.Contains(body, `class="failure"`) {
		t.Error("failed login row lacks failure class")
	}
	_, body = e.get(t, c, "/audit?area=auth&project=")
	for _, row := range strings.Split(body, "<tr")[1:] {
		if strings.Contains(row, "login.succeeded") && strings.Contains(row, "failure") {
			t.Error("success row highlighted")
		}
	}
}

func TestAuditPagination(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	for i := 0; i < 60; i++ {
		seedAudit(t, e, audit.Entry{Event: audit.SecretUpdated, Project: "pg", Environment: "dev", Detail: fmt.Sprintf("K%d", i)})
	}
	_, body := e.get(t, c, "/audit?project=pg&area=secrets&page=2")
	if n := strings.Count(body, "<tr data-audit-row"); n != 10 {
		t.Errorf("page 2 rows = %d, want 10", n)
	}
	if !strings.Contains(body, "Previous") || strings.Contains(body, "Next") {
		t.Error("page 2 pager wrong")
	}
	if !strings.Contains(body, "project=pg") || !strings.Contains(body, "area=secrets") {
		t.Error("pager lost filters")
	}
	_, body = e.get(t, c, "/audit?project=pg")
	if n := strings.Count(body, "<tr data-audit-row"); n != 50 {
		t.Errorf("page 1 rows = %d, want 50", n)
	}
	if strings.Contains(body, "Previous") || !strings.Contains(body, "Next") {
		t.Error("page 1 pager wrong")
	}
}

func TestAuditRequiresSession(t *testing.T) {
	e := newTestEnv(t)
	resp, _ := e.get(t, e.client(t), "/audit")
	if resp.StatusCode == 200 {
		t.Error("anonymous reached /audit")
	}
}

func TestAuditShowsMeta(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	seedAudit(t, e, audit.Entry{ActorType: audit.ActorAnonymous, Event: audit.TokenRejected, Detail: "ath_abcdefgh",
		Meta: map[string]any{"reason": "expired"}})
	seedAudit(t, e, audit.Entry{Event: audit.EnvImported, Project: "p", Environment: "dev",
		Meta: map[string]any{"keys": []string{"B", "A"}, "added": 2, "note": "<b>x</b>", "long": strings.Repeat("y", 300)}})
	_, body := e.get(t, c, "/audit")
	for _, want := range []string{"reason=expired", "added=2", "keys=B, A", "note=&lt;b&gt;x&lt;/b&gt;", "…"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "<b>x</b>") {
		t.Error("meta not escaped")
	}
	if strings.Contains(body, strings.Repeat("y", 300)) {
		t.Error("long meta value not truncated")
	}
	// Keys are sorted: added before keys before long before note.
	if i, j := strings.Index(body, "added=2"), strings.Index(body, "note="); i < 0 || j < i {
		t.Error("meta keys not sorted")
	}
}

func TestAuditShowsTokenCreatedName(t *testing.T) {
	e, c := secretsEnv(t)
	createToken(t, e, c, "gh-deploy")
	_, body := e.get(t, c, "/audit")
	if !strings.Contains(body, "name=gh-deploy") {
		t.Fatalf("token.created name not shown: %q", body)
	}
}
