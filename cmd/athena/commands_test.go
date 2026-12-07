package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"athena/internal/audit"
	"athena/internal/auth"
	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/vault"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func TestBackupCreatesReadableCopy(t *testing.T) {
	ctx := context.Background()
	c := newCLI(t)
	a := c.open(t)
	p, err := a.Vault.CreateProject(ctx, "billing-api", []string{"prod"})
	if err != nil {
		t.Fatal(err)
	}
	envs, _ := a.Vault.ListEnvironments(ctx, p.ID)
	if _, err := a.Vault.PutSecret(ctx, envs[0].ID, "K", "multi\nline"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := runBackup(ctx, a, dest); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v %v", fi, err)
	}
	st, err := store.Open(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := store.EnsureActiveKey(ctx, st, a.Ring); err != nil {
		t.Fatal(err)
	}
	got, err := vault.New(st, a.Ring).GetAll(ctx, envs[0].ID)
	if err != nil || got["K"] != "multi\nline" {
		t.Fatalf("got %v err %v", got, err)
	}
	err = runBackup(ctx, a, dest)
	if err == nil || !strings.Contains(err.Error(), dest) {
		t.Fatalf("second backup err = %v", err)
	}
	recs, _, _ := a.Audit.List(ctx, audit.Filter{Limit: 5})
	found := false
	for _, r := range recs {
		if r.Event == audit.BackupCreated && r.ActorType == audit.ActorCLI && r.Meta["path"] == dest {
			found = true
		}
	}
	if !found {
		t.Fatalf("no backup.created audit: %+v", recs)
	}
	missing := filepath.Join(t.TempDir(), "missing", "b.db")
	if err := runBackup(ctx, a, missing); err == nil {
		t.Fatal("missing dir accepted")
	}
	// Failure after the file was created leaves nothing behind.
	failDest := filepath.Join(t.TempDir(), "f.db")
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := runBackup(cctx, a, failDest); err == nil {
		t.Fatal("cancelled backup succeeded")
	}
	if _, err := os.Lstat(failDest); !os.IsNotExist(err) {
		t.Fatalf("partial file left behind: %v", err)
	}
}

func TestBackupUselessWithoutKey(t *testing.T) {
	ctx := context.Background()
	c := newCLI(t)
	a := c.open(t)
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := runBackup(ctx, a, dest); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ring, err := crypto.NewEnvKeyring(crypto.GenerateMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.EnsureActiveKey(ctx, st, ring)
	var missing *store.ActiveKeyMissingError
	if !errorsAs(err, &missing) {
		t.Fatalf("err = %v", err)
	}
}

func TestDisable2FA(t *testing.T) {
	ctx := context.Background()
	c := newCLI(t)
	a := c.open(t)
	if err := a.Admin.SetPassword(ctx, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	// Not enabled: idempotent, no audit.
	if err := runDisable2FA(ctx, a); err != nil {
		t.Fatal(err)
	}
	if recs, _, _ := a.Audit.List(ctx, audit.Filter{}); len(recs) != 0 {
		t.Fatalf("audit on no-op: %+v", recs)
	}
	secret, _, err := auth.GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admin.EnableTOTP(ctx, secret, code); err != nil {
		t.Fatal(err)
	}
	if err := runDisable2FA(ctx, a); err != nil {
		t.Fatal(err)
	}
	if on, _ := a.Admin.TOTPEnabled(ctx); on {
		t.Fatal("still enabled")
	}
	recs, _, _ := a.Audit.List(ctx, audit.Filter{})
	if len(recs) != 1 || recs[0].Event != audit.TOTPDisabled || recs[0].ActorType != audit.ActorCLI {
		t.Fatalf("audit %+v", recs)
	}
	if code := c.run("", "backup"); code != 2 {
		t.Fatalf("backup no args: %d", code)
	}
}

func errorsAs(err error, target **store.ActiveKeyMissingError) bool { return errors.As(err, target) }
