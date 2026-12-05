package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"athena/internal/app"
	"athena/internal/audit"
	"athena/internal/config"
	"athena/internal/crypto"
)

type cli struct {
	env            map[string]string
	stdout, stderr bytes.Buffer
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "master.keys")
	if err := os.WriteFile(keyFile, []byte(crypto.GenerateMasterKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &cli{env: map[string]string{
		"ATHENA_DATA_DIR":        dir,
		"ATHENA_MASTER_KEY_FILE": keyFile,
		"ATHENA_BASE_URL":        "http://localhost:8080",
	}}
}

func (c *cli) run(stdin string, args ...string) int {
	c.stdout.Reset()
	c.stderr.Reset()
	return run(args, env{
		getenv: func(k string) string { return c.env[k] },
		stdin:  strings.NewReader(stdin),
		stdout: &c.stdout,
		stderr: &c.stderr,
	})
}

func (c *cli) open(t *testing.T) *app.App {
	t.Helper()
	cfg, err := config.Load(func(k string) string { return c.env[k] })
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.Open(context.Background(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

func TestVersion(t *testing.T) {
	c := newCLI(t)
	if code := c.run("", "version"); code != 0 || strings.TrimSpace(c.stdout.String()) != version {
		t.Fatalf("code %d stdout %q", code, c.stdout.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	c := newCLI(t)
	if code := c.run("", "frobnicate"); code != 2 || !strings.Contains(c.stderr.String(), "usage:") {
		t.Fatalf("code %d stderr %q", code, c.stderr.String())
	}
}

func TestKeygen(t *testing.T) {
	c := newCLI(t)
	if code := c.run("", "keygen"); code != 0 {
		t.Fatalf("code %d", code)
	}
	key := strings.TrimSpace(c.stdout.String())
	if _, err := crypto.ParseKeyring(key); err != nil {
		t.Fatalf("stdout is not a valid key: %q: %v", key, err)
	}
	if !strings.Contains(c.stderr.String(), "Store this key offline. Losing it means losing every secret.") {
		t.Errorf("stderr = %q", c.stderr.String())
	}
	if strings.Contains(c.stderr.String(), key) {
		t.Error("key written to stderr")
	}
}

func TestSetPasswordFromStdin(t *testing.T) {
	c := newCLI(t)
	if code := c.run("correct horse battery\r\n", "set-password"); code != 0 {
		t.Fatalf("code %d stderr %q", code, c.stderr.String())
	}
	a := c.open(t)
	if _, err := a.Admin.Authenticate(context.Background(), "correct horse battery", ""); err != nil {
		t.Fatalf("authenticate with new password: %v", err)
	}
	recs, _, err := a.Audit.List(context.Background(), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Event != audit.PasswordSet || recs[0].ActorType != audit.ActorCLI {
		t.Fatalf("audit = %+v", recs)
	}
	if strings.Contains(c.stdout.String()+c.stderr.String(), "correct horse battery") {
		t.Error("password echoed")
	}
}

func TestSetPasswordRejectsShort(t *testing.T) {
	c := newCLI(t)
	if code := c.run("short\n", "set-password"); code == 0 {
		t.Fatal("short password accepted")
	}
	if !strings.Contains(c.stderr.String(), "at least 12 characters") {
		t.Errorf("stderr = %q", c.stderr.String())
	}
	setUp, err := c.open(t).Admin.IsSetUp(context.Background())
	if err != nil || setUp {
		t.Fatalf("set up = %v, err %v", setUp, err)
	}
}

func TestServeRequiresConfig(t *testing.T) {
	c := newCLI(t)
	delete(c.env, "ATHENA_BASE_URL")
	if code := c.run("", "serve"); code != 1 || !strings.Contains(c.stderr.String(), "ATHENA_BASE_URL") {
		t.Fatalf("code %d stderr %q", code, c.stderr.String())
	}
}
