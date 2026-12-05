package vault

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"athena/internal/crypto"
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
	ps, _ := v.ListProjects(ctx)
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
	e2, _ := v.CreateEnvironment(ctx, p.ID, "prod")
	if err := v.RenameEnvironment(ctx, e2.ID, "dev"); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename env: %v", err)
	}
	v.PutSecret(ctx, e.ID, "A", "1")
	v.PutSecret(ctx, e.ID, "B", "2")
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
	v.PutSecret(ctx, e.ID, "API_KEY", "k")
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
	v.PutSecret(ctx, e.ID, "K", value)
	var ct []byte
	if err := st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID).Scan(&ct); err != nil {
		t.Fatal(err)
	}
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
	v.PutSecret(ctx, e.ID, "OLD", "val")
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
	st.DB.QueryRow(`SELECT version FROM secrets WHERE key='NEW'`).Scan(&ver)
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
	v.PutSecret(ctx, e.ID, "K", "val")
	var before, after []byte
	st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID).Scan(&before)
	if err := v.RenameEnvironment(ctx, e.ID, "development"); err != nil {
		t.Fatal(err)
	}
	if err := v.RenameProject(ctx, p.ID, "app2"); err != nil {
		t.Fatal(err)
	}
	st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=?`, e.ID).Scan(&after)
	if !bytes.Equal(before, after) {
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
	v.PutSecret(ctx, e.ID, "A", "aaa")
	v.PutSecret(ctx, e.ID, "B", "bbb")
	_, err := st.DB.Exec(`UPDATE secrets SET
		value_ct=(SELECT value_ct FROM secrets WHERE key='A'),
		value_nonce=(SELECT value_nonce FROM secrets WHERE key='A') WHERE key='B'`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.GetSecret(ctx, e.ID, "B"); !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("%v", err)
	}
}

func TestDeleteEnvironmentRevokesTokens(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "billing-api", "dev", "prod")
	e := mustEnv(t, v, p, "prod")
	v.PutSecret(ctx, e.ID, "A", "1")
	v.PutSecret(ctx, e.ID, "B", "2")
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
	st.DB.QueryRow(`SELECT revoked_at,revoke_reason,env_label,environment_id FROM tokens WHERE name='t1'`).Scan(&revoked, &reason, &label, &envID)
	if revoked == 0 || reason != "environment deleted" || label != "billing-api/prod" || envID != nil {
		t.Fatalf("%d %q %q %v", revoked, reason, label, envID)
	}
	var r2 int64
	st.DB.QueryRow(`SELECT revoked_at FROM tokens WHERE name='t2'`).Scan(&r2)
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
	v.PutSecret(ctx, e.ID, "A", "1")
	st.DB.Exec(`INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at) VALUES('t','p','h',?,1)`, e.ID)
	sum, err := v.DeleteProject(ctx, p.ID)
	if err != nil || sum.Tokens != 1 || sum.Secrets != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	var label string
	st.DB.QueryRow(`SELECT env_label FROM tokens WHERE name='t'`).Scan(&label)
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
	v.PutSecret(ctx, dev.ID, "A", "1")
	v.PutSecret(ctx, prod.ID, "A", "1")
	v.PutSecret(ctx, prod.ID, "B", "1")
	st.DB.Exec(`INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at) VALUES('t','p','h',?,1)`, prod.ID)
	st.DB.Exec(`INSERT INTO tokens(name,display_prefix,token_hash,environment_id,created_at,revoked_at) VALUES('t2','p','h2',?,1,2)`, prod.ID)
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
