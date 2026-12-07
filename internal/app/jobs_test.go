package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"athena/internal/config"
	"athena/internal/crypto"
)

func TestRunJobsPurges(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "master.keys")
	if err := os.WriteFile(keyFile, []byte(crypto.GenerateMasterKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{DataDir: dir, MasterKeyFile: keyFile, AuditRetention: 24 * time.Hour,
		SessionIdle: time.Minute, SessionMax: time.Hour}
	a, err := Open(context.Background(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	old := time.Now().Add(-48 * time.Hour).Unix()
	now := time.Now().Unix()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO audit_log (ts, actor_type, event) VALUES (?, 'cli', 'password.set')`, old)
	exec(`INSERT INTO audit_log (ts, actor_type, event) VALUES (?, 'cli', 'password.set')`, now)
	exec(`INSERT INTO sessions (id_hash, csrf_token, created_at, last_seen_at, expires_at) VALUES ('old','c',?,?,?)`, old, old, old+10)
	exec(`INSERT INTO sessions (id_hash, csrf_token, created_at, last_seen_at, expires_at) VALUES ('new','c',?,?,?)`, now, now, now+3600)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.runJobs(ctx, time.Hour, time.Hour); close(done) }()
	// The first pass runs immediately; stop once it has happened.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n, s int
		a.Store.DB.QueryRow(`SELECT count(*) FROM audit_log`).Scan(&n)
		a.Store.DB.QueryRow(`SELECT count(*) FROM sessions`).Scan(&s)
		if n == 1 && s == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not purged: audit %d sessions %d", n, s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunJobs did not stop on cancel")
	}
}
