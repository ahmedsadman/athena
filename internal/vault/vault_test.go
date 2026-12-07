package vault

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/validate"
)

var ctx = context.Background()

func mustProject(t *testing.T, v *Vault, name string, envs ...string) Project {
	t.Helper()
	p, err := v.CreateProject(ctx, name, envs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustPut(t *testing.T, v *Vault, envID int64, key, value string) {
	t.Helper()
	if _, err := v.PutSecret(ctx, envID, key, value); err != nil {
		t.Fatal(err)
	}
}

func mustExec(t *testing.T, st *store.Store, q string, args ...any) {
	t.Helper()
	if _, err := st.DB.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func mustScan(t *testing.T, row *sql.Row, dest ...any) {
	t.Helper()
	if err := row.Scan(dest...); err != nil {
		t.Fatal(err)
	}
}

func mustEnv(t *testing.T, v *Vault, p Project, name string) Environment {
	t.Helper()
	e, err := v.EnvironmentByName(ctx, p.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCreateProjectWithEnvironments(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "billing-api", "dev", "staging", "prod")
	envs, err := v.ListEnvironments(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range envs {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "dev,staging,prod" {
		t.Fatalf("got %v", names)
	}
	ps, err := v.ListProjects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].Name != "billing-api" {
		t.Fatalf("projects %v", ps)
	}
	pr, en, err := v.EnvironmentPath(ctx, envs[2].ID)
	if err != nil || pr != "billing-api" || en != "prod" {
		t.Fatalf("path %q %q %v", pr, en, err)
	}
	if _, err := v.ProjectByName(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestDuplicateNamesConflict(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	if _, err := v.CreateProject(ctx, "app", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("project: %v", err)
	}
	if _, err := v.CreateProject(ctx, "other", []string{"dev", "dev"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup envs: %v", err)
	}
	if _, err := v.ProjectByName(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("project not rolled back: %v", err)
	}
	if _, err := v.CreateEnvironment(ctx, p.ID, "dev"); !errors.Is(err, ErrConflict) {
		t.Fatalf("env: %v", err)
	}
	q := mustProject(t, v, "second")
	if err := v.RenameProject(ctx, q.ID, "app"); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename project: %v", err)
	}
	e := mustEnv(t, v, p, "dev")
	e2, err := v.CreateEnvironment(ctx, p.ID, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RenameEnvironment(ctx, e2.ID, "dev"); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename env: %v", err)
	}
	mustPut(t, v, e.ID, "A", "1")
	mustPut(t, v, e.ID, "B", "2")
	if err := v.UpdateSecret(ctx, e.ID, "A", "B", "1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("secret: %v", err)
	}
	if got, _ := v.GetSecret(ctx, e.ID, "A"); got != "1" {
		t.Fatalf("A changed: %q", got)
	}
}

func TestInvalidNamesRejected(t *testing.T) {
	v, _, _ := newTestVault(t)
	var ve *validate.Error
	if _, err := v.CreateProject(ctx, "bad name!", nil); !errors.As(err, &ve) {
		t.Fatalf("project: %v", err)
	}
	if _, err := v.CreateProject(ctx, "ok", []string{"bad env!"}); !errors.As(err, &ve) {
		t.Fatalf("env in project: %v", err)
	}
	p := mustProject(t, v, "ok2", "dev")
	e := mustEnv(t, v, p, "dev")
	if _, err := v.CreateEnvironment(ctx, p.ID, ""); !errors.As(err, &ve) {
		t.Fatalf("env: %v", err)
	}
	if err := v.RenameProject(ctx, p.ID, "x y"); !errors.As(err, &ve) {
		t.Fatalf("rename: %v", err)
	}
	if err := v.RenameEnvironment(ctx, e.ID, "x y"); !errors.As(err, &ve) {
		t.Fatalf("rename env: %v", err)
	}
	if _, err := v.PutSecret(ctx, e.ID, "1bad-key", "v"); !errors.As(err, &ve) {
		t.Fatalf("key: %v", err)
	}
	if err := v.UpdateSecret(ctx, e.ID, "A", "bad key", "v"); !errors.As(err, &ve) {
		t.Fatalf("update key: %v", err)
	}
}

func TestSecretRoundTripAndListHasNoValues(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	created, err := v.PutSecret(ctx, e.ID, "DB_URL", "postgres://x")
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	created, err = v.PutSecret(ctx, e.ID, "DB_URL", "postgres://y")
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	mustPut(t, v, e.ID, "API_KEY", "k")
	got, err := v.GetSecret(ctx, e.ID, "DB_URL")
	if err != nil || got != "postgres://y" {
		t.Fatalf("%q %v", got, err)
	}
	metas, _ := v.ListSecrets(ctx, e.ID)
	if len(metas) != 2 || metas[0].Key != "API_KEY" || metas[1].Key != "DB_URL" {
		t.Fatalf("%v", metas)
	}
	all, _ := v.GetAll(ctx, e.ID)
	if len(all) != 2 || all["API_KEY"] != "k" {
		t.Fatalf("%v", all)
	}
	if _, err := v.GetSecret(ctx, e.ID, "NOPE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := v.GetSecret(ctx, 9999, "A"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := v.DeleteSecret(ctx, e.ID, "API_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteSecret(ctx, e.ID, "API_KEY"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestValueStoredEncrypted(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	value := "super-secret-plaintext-value"
	mustPut(t, v, e.ID, "K", value)
	var ct []byte
	mustScan(t, st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID), &ct)
	if bytes.Contains(ct, []byte(value)) {
		t.Fatal("plaintext in ciphertext")
	}
}

func TestCRLFNormalised(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	if _, err := v.PutSecret(ctx, e.ID, "PEM", "-----BEGIN-----\r\nabc\r\n-----END-----\r\n"); err != nil {
		t.Fatal(err)
	}
	got, _ := v.GetSecret(ctx, e.ID, "PEM")
	if strings.Contains(got, "\r") || got != "-----BEGIN-----\nabc\n-----END-----\n" {
		t.Fatalf("%q", got)
	}
}

func TestUpdateSecretRenameKeepsValue(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "OLD", "val")
	if err := v.UpdateSecret(ctx, e.ID, "OLD", "NEW", "val"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.GetSecret(ctx, e.ID, "OLD"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if got, err := v.GetSecret(ctx, e.ID, "NEW"); err != nil || got != "val" {
		t.Fatalf("%q %v", got, err)
	}
	var ver int
	mustScan(t, st.DB.QueryRow(`SELECT version FROM secrets WHERE key='NEW'`), &ver)
	if ver != 2 {
		t.Fatalf("version %d", ver)
	}
	if err := v.UpdateSecret(ctx, e.ID, "MISSING", "X", "v"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := v.UpdateSecret(ctx, e.ID, "NEW", "NEW", "other"); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.GetSecret(ctx, e.ID, "NEW"); got != "other" {
		t.Fatalf("%q", got)
	}
}

func TestRenameEnvironmentNoReencrypt(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "K", "val")
	var before, after []byte
	mustScan(t, st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID), &before)
	if len(before) == 0 {
		t.Fatal("no ciphertext before rename")
	}
	if err := v.RenameEnvironment(ctx, e.ID, "development"); err != nil {
		t.Fatal(err)
	}
	if err := v.RenameProject(ctx, p.ID, "app2"); err != nil {
		t.Fatal(err)
	}
	mustScan(t, st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID), &after)
	if len(after) == 0 || !bytes.Equal(before, after) {
		t.Fatal("ciphertext changed")
	}
	if got, err := v.GetSecret(ctx, e.ID, "K"); err != nil || got != "val" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestCiphertextSwapFails(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "A", "aaa")
	mustPut(t, v, e.ID, "B", "bbb")
	mustExec(t, st, `UPDATE secrets SET
		value_ct=(SELECT value_ct FROM secrets WHERE key='A'),
		value_nonce=(SELECT value_nonce FROM secrets WHERE key='A') WHERE key='B'`)
	if _, err := v.GetSecret(ctx, e.ID, "B"); !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("%v", err)
	}
}

func TestDeleteEnvironmentRevokesTokens(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "billing-api", "dev", "prod")
	e := mustEnv(t, v, p, "prod")
	mustPut(t, v, e.ID, "A", "1")
	mustPut(t, v, e.ID, "B", "2")
	ins := func(name string, revoked any) {
		_, err := st.DB.Exec(`INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at,revoked_at)
			VALUES(?,?,?,?,1,?)`, name, "p", name, e.ID, revoked)
		if err != nil {
			t.Fatal(err)
		}
	}
	ins("t1", nil)
	ins("t2", 5) // already revoked: not counted, untouched
	sum, err := v.DeleteEnvironment(ctx, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Tokens != 1 || sum.Secrets != 2 {
		t.Fatalf("%+v", sum)
	}
	var revoked int64
	var reason, label string
	var envID *int64
	mustScan(t, st.DB.QueryRow(`SELECT revoked_at,revoke_reason,env_label,environment_id FROM tokens WHERE name='t1'`), &revoked, &reason, &label, &envID)
	if revoked == 0 || reason != "environment deleted" || label != "billing-api/prod" || envID != nil {
		t.Fatalf("%d %q %q %v", revoked, reason, label, envID)
	}
	var r2 int64
	mustScan(t, st.DB.QueryRow(`SELECT revoked_at FROM tokens WHERE name='t2'`), &r2)
	if r2 != 5 {
		t.Fatalf("t2 revoked_at %d", r2)
	}
	if _, err := v.DeleteEnvironment(ctx, e.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestDeleteProjectRevokesTokens(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "proj", "dev", "prod")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "A", "1")
	mustExec(t, st, `INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at) VALUES('t','p','h',?,1)`, e.ID)
	sum, err := v.DeleteProject(ctx, p.ID)
	if err != nil || sum.Tokens != 1 || sum.Secrets != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	var label string
	mustScan(t, st.DB.QueryRow(`SELECT env_label FROM tokens WHERE name='t'`), &label)
	if label != "proj/dev" {
		t.Fatalf("%q", label)
	}
	if _, err := v.ProjectByName(ctx, "proj"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestDeletionImpactCounts(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev", "prod")
	dev := mustEnv(t, v, p, "dev")
	prod := mustEnv(t, v, p, "prod")
	mustPut(t, v, dev.ID, "A", "1")
	mustPut(t, v, prod.ID, "A", "1")
	mustPut(t, v, prod.ID, "B", "1")
	mustExec(t, st, `INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at) VALUES('t','p','h',?,1)`, prod.ID)
	mustExec(t, st, `INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at,revoked_at) VALUES('t2','p','h2',?,1,2)`, prod.ID)
	s, err := v.DeletionImpact(ctx, p.ID, nil)
	if err != nil || s.Secrets != 3 || s.Tokens != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	s, _ = v.DeletionImpact(ctx, p.ID, &dev.ID)
	if s.Secrets != 1 || s.Tokens != 0 {
		t.Fatalf("%+v", s)
	}
	// counts only: nothing deleted
	if all, _ := v.GetAll(ctx, prod.ID); len(all) != 2 {
		t.Fatal("impact mutated data")
	}
}

func TestValueTooLarge(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	var ve *validate.Error
	if _, err := v.PutSecret(ctx, e.ID, "BIG", strings.Repeat("a", 65537)); !errors.As(err, &ve) {
		t.Fatalf("%v", err)
	}
}

func TestUpdateSecretCRLFNormalised(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "K", "x")
	if err := v.UpdateSecret(ctx, e.ID, "K", "K", "a\r\nb\r\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := v.GetSecret(ctx, e.ID, "K"); err != nil || got != "a\nb\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestCrossEnvironmentCiphertextMoveFails(t *testing.T) {
	v, st, _ := newTestVault(t)
	p1 := mustProject(t, v, "one", "dev")
	p2 := mustProject(t, v, "two", "dev")
	for _, pair := range []struct{ a, b Environment }{
		{mustEnv(t, v, p1, "dev"), mustEnv(t, v, p2, "dev")},
	} {
		mustPut(t, v, pair.a.ID, "K", "from-a")
		mustPut(t, v, pair.b.ID, "K", "from-b")
		mustExec(t, st, `UPDATE secrets SET
			value_ct=(SELECT value_ct FROM secrets WHERE environment_id=? AND key='K'),
			value_nonce=(SELECT value_nonce FROM secrets WHERE environment_id=? AND key='K')
			WHERE environment_id=? AND key='K'`, pair.a.ID, pair.a.ID, pair.b.ID)
		if _, err := v.GetSecret(ctx, pair.b.ID, "K"); !errors.Is(err, crypto.ErrDecrypt) {
			t.Fatalf("different project: %v", err)
		}
	}
	// same project, second environment
	e2, err := v.CreateEnvironment(ctx, p1.ID, "prod")
	if err != nil {
		t.Fatal(err)
	}
	e1 := mustEnv(t, v, p1, "dev")
	mustPut(t, v, e2.ID, "K", "from-e2")
	mustExec(t, st, `UPDATE secrets SET
		value_ct=(SELECT value_ct FROM secrets WHERE environment_id=? AND key='K'),
		value_nonce=(SELECT value_nonce FROM secrets WHERE environment_id=? AND key='K')
		WHERE environment_id=? AND key='K'`, e1.ID, e1.ID, e2.ID)
	if _, err := v.GetSecret(ctx, e2.ID, "K"); !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("same project: %v", err)
	}
}

func TestRenameUpdatesTokenEnvLabel(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev", "prod", "old")
	dev := mustEnv(t, v, p, "dev")
	prod := mustEnv(t, v, p, "prod")
	old := mustEnv(t, v, p, "old")
	other := mustProject(t, v, "other", "dev")
	otherDev := mustEnv(t, v, other, "dev")
	ins := func(name string, envID int64, label string) {
		mustExec(t, st, `INSERT INTO tokens(name,display_prefix,token_hash,environment_id,env_label,created_at) VALUES(?,?,?,?,?,1)`,
			name, "p", name, envID, label)
	}
	ins("t-dev", dev.ID, "app/dev")
	ins("t-prod", prod.ID, "app/prod")
	ins("t-old", old.ID, "app/old")
	ins("t-other", otherDev.ID, "other/dev")
	if _, err := v.DeleteEnvironment(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	label := func(name string) string {
		var l string
		mustScan(t, st.DB.QueryRow(`SELECT env_label FROM tokens WHERE name=?`, name), &l)
		return l
	}
	if err := v.RenameEnvironment(ctx, dev.ID, "development"); err != nil {
		t.Fatal(err)
	}
	if got := label("t-dev"); got != "app/development" {
		t.Fatalf("after env rename: %q", got)
	}
	if got := label("t-prod"); got != "app/prod" {
		t.Fatalf("sibling env changed: %q", got)
	}
	if err := v.RenameProject(ctx, p.ID, "app2"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"t-dev": "app2/development", "t-prod": "app2/prod",
		"t-old": "app/old", "t-other": "other/dev",
	} {
		if got := label(name); got != want {
			t.Fatalf("%s: got %q want %q", name, got, want)
		}
	}
}

func TestSecretMetaAndCreateSecret(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "app", "dev")
	e := mustEnv(t, v, p, "dev")
	if err := v.CreateSecret(ctx, e.ID, "DB_URL", "a\r\nb"); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.GetSecret(ctx, e.ID, "DB_URL"); got != "a\nb" {
		t.Fatalf("value %q", got)
	}
	m, err := v.SecretMeta(ctx, e.ID, "DB_URL")
	if err != nil || m.Key != "DB_URL" || m.UpdatedAt.IsZero() || m.UpdatedAt.Location() != time.UTC {
		t.Fatalf("meta %+v %v", m, err)
	}
	list, _ := v.ListSecrets(ctx, e.ID)
	if len(list) != 1 || !list[0].UpdatedAt.Equal(m.UpdatedAt) {
		t.Fatalf("list %v", list)
	}
	if err := v.CreateSecret(ctx, e.ID, "DB_URL", "other"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if got, _ := v.GetSecret(ctx, e.ID, "DB_URL"); got != "a\nb" {
		t.Fatalf("duplicate overwrote: %q", got)
	}
	var ve *validate.Error
	if err := v.CreateSecret(ctx, e.ID, "bad key", "x"); !errors.As(err, &ve) {
		t.Fatalf("bad key: %v", err)
	}
	if err := v.CreateSecret(ctx, 9999, "K", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing env: %v", err)
	}
	if _, err := v.SecretMeta(ctx, e.ID, "NOPE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
}

func TestListEnvironmentPaths(t *testing.T) {
	v, _, _ := newTestVault(t)
	if got, err := v.ListEnvironmentPaths(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	b := mustProject(t, v, "b", "prod", "dev")
	a := mustProject(t, v, "a", "staging")
	mustProject(t, v, "c") // no environments: not listed
	got, err := v.ListEnvironmentPaths(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []EnvPath{
		{mustEnv(t, v, a, "staging").ID, "a", "staging"},
		{mustEnv(t, v, b, "prod").ID, "b", "prod"},
		{mustEnv(t, v, b, "dev").ID, "b", "dev"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
