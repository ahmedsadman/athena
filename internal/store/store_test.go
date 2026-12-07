package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"athena/internal/crypto"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "athena.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func ring(t *testing.T, keys ...string) *crypto.Keyring {
	t.Helper()
	v := ""
	for i, k := range keys {
		if i > 0 {
			v += ","
		}
		v += k
	}
	r, err := crypto.NewEnvKeyring(v)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOpenMigratesAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, path := openTemp(t)
	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	v, ok, err := GetMeta(ctx, s2.DB, "schema_version")
	if err != nil || !ok || v != "1" {
		t.Fatalf("schema_version = %q %v %v", v, ok, err)
	}
	for _, tbl := range []string{"meta", "admin", "recovery_codes", "sessions", "projects", "environments", "secrets", "tokens", "audit_log"} {
		var n int
		if err := s.DB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing (%v)", tbl, err)
		}
	}
}

func TestPragmas(t *testing.T) {
	s, _ := openTemp(t)
	var mode string
	if err := s.DB.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q %v", mode, err)
	}
	var fk int
	if err := s.DB.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d %v", fk, err)
	}
	var bt int
	if err := s.DB.QueryRow(`PRAGMA busy_timeout`).Scan(&bt); err != nil || bt != 10000 {
		t.Fatalf("busy_timeout = %d %v", bt, err)
	}
	var ts int
	if err := s.DB.QueryRow(`PRAGMA temp_store`).Scan(&ts); err != nil || ts != 2 {
		t.Fatalf("temp_store = %d %v (want 2, MEMORY: the root filesystem is read-only)", ts, err)
	}
	ctx := context.Background()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO projects(name, created_at, updated_at) VALUES('p', 1, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := res.LastInsertId()
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO environments(project_id, name, dek_ct, dek_nonce, created_at, updated_at) VALUES(?, 'e', x'00', x'00', 1, 1)`, pid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, pid); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM environments`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("environments after cascade = %d %v", n, err)
	}
}

func TestEnsureActiveKeyFirstStart(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	r := ring(t, crypto.GenerateMasterKey())
	k, err := EnsureActiveKey(ctx, s, r)
	if err != nil {
		t.Fatal(err)
	}
	fp, ok, _ := GetMeta(ctx, s.DB, MetaActiveKey)
	if !ok || fp != k.Fingerprint() {
		t.Fatalf("stored %q want %q", fp, k.Fingerprint())
	}
	k2, err := ActiveKey(ctx, s.DB, r)
	if err != nil || k2.Fingerprint() != k.Fingerprint() {
		t.Fatalf("ActiveKey: %v", err)
	}
}

func TestEnsureActiveKeyFirstStartTwoKeys(t *testing.T) {
	s, _ := openTemp(t)
	r := ring(t, crypto.GenerateMasterKey(), crypto.GenerateMasterKey())
	_, err := EnsureActiveKey(context.Background(), s, r)
	if err == nil || err.Error() != "first start requires exactly one key in the keyring" {
		t.Fatalf("err = %v", err)
	}
	if _, ok, _ := GetMeta(context.Background(), s.DB, MetaActiveKey); ok {
		t.Fatal("fingerprint stored despite error")
	}
}

func TestEnsureActiveKeyMissing(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	a, b := crypto.GenerateMasterKey(), crypto.GenerateMasterKey()
	ka, err := EnsureActiveKey(ctx, s, ring(t, a))
	if err != nil {
		t.Fatal(err)
	}
	_, err = EnsureActiveKey(ctx, s, ring(t, b))
	var missing *ActiveKeyMissingError
	if !errors.As(err, &missing) || missing.ShortID != ka.ShortID() {
		t.Fatalf("err = %v", err)
	}
	want := "master key " + ka.ShortID() + " not found in keyring; restore it from your offline copy"
	if err.Error() != want {
		t.Fatalf("msg = %q", err.Error())
	}
}

func TestConcurrentProcessesNoBusy(t *testing.T) {
	ctx := context.Background()
	s1, path := openTemp(t)
	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 800)
	for i, s := range []*Store{s1, s2} {
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(s *Store, id string) {
				defer wg.Done()
				for n := 0; n < 50; n++ {
					key := fmt.Sprintf("k-%s-%d", id, n%5)
					if err := s.WithTx(ctx, func(tx *sql.Tx) error {
						return SetMeta(ctx, tx, key, fmt.Sprint(n))
					}); err != nil {
						errs <- err
					}
				}
			}(s, fmt.Sprintf("%d-%d", i, g))
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestWithTxRollsBackOnErrorAndPanic(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	boom := errors.New("boom")
	if err := s.WithTx(ctx, func(tx *sql.Tx) error {
		SetMeta(ctx, tx, "x", "1")
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	func() {
		defer func() { _ = recover() }()
		s.WithTx(ctx, func(tx *sql.Tx) error {
			SetMeta(ctx, tx, "y", "1")
			panic("p")
		})
	}()
	for _, k := range []string{"x", "y"} {
		if _, ok, _ := GetMeta(ctx, s.DB, k); ok {
			t.Errorf("%s not rolled back", k)
		}
	}
}

func TestUniqueViolationDetected(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	ins := `INSERT INTO projects(name, created_at, updated_at) VALUES('a', 1, 1)`
	if _, err := s.DB.ExecContext(ctx, ins); err != nil {
		t.Fatal(err)
	}
	_, err := s.DB.ExecContext(ctx, ins)
	if !IsUniqueViolation(err) {
		t.Fatalf("err = %v", err)
	}
	if IsUniqueViolation(errors.New("x")) || IsUniqueViolation(nil) {
		t.Fatal("false positive")
	}
}

func TestConcurrentFreshOpen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "fresh.db")
	var wg sync.WaitGroup
	stores := make([]*Store, 2)
	errs := make([]error, 2)
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			stores[i], errs[i] = Open(ctx, path)
		}(i)
	}
	wg.Wait()
	for i := range stores {
		if errs[i] != nil {
			t.Fatalf("open %d: %v", i, errs[i])
		}
		defer stores[i].Close()
	}
	if v, _, _ := GetMeta(ctx, stores[0].DB, "schema_version"); v != "1" {
		t.Fatalf("schema_version = %q", v)
	}
}
