package vault

import (
	"context"
	"path/filepath"
	"testing"

	"athena/internal/crypto"
	"athena/internal/store"
)

func newTestVault(t *testing.T) (*Vault, *store.Store, *crypto.Keyring) {
	t.Helper()
	ctx := context.Background()
	ring, err := crypto.NewEnvKeyring(crypto.GenerateMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "athena.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := store.EnsureActiveKey(ctx, st, ring); err != nil {
		t.Fatal(err)
	}
	return New(st, ring), st, ring
}
