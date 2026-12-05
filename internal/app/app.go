// Package app wires Athena's domain services together from configuration.
// It must not import internal/web (web imports app).
package app

import (
	"context"
	"errors"
	"fmt"

	"athena/internal/audit"
	"athena/internal/auth"
	"athena/internal/config"
	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/tokens"
	"athena/internal/vault"
)

// App holds the opened store and every service built on it.
type App struct {
	Cfg      config.Config
	Store    *store.Store
	Ring     *crypto.Keyring
	Vault    *vault.Vault
	Admin    *auth.Admin
	Sessions *auth.Sessions
	Tokens   *tokens.Service
	Audit    *audit.Logger
	Version  string
}

// Open loads the keyring, opens the database and verifies the active key.
func Open(ctx context.Context, cfg config.Config, version string) (*App, error) {
	var (
		ring *crypto.Keyring
		err  error
	)
	switch {
	case cfg.UsesEnvKey():
		ring, err = crypto.NewEnvKeyring(cfg.MasterKeyEnv)
	case cfg.MasterKeyFile != "":
		ring, err = crypto.NewFileKeyring(cfg.MasterKeyFile)
	default:
		err = errors.New("no master key configured")
	}
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if _, err := store.EnsureActiveKey(ctx, st, ring); err != nil {
		st.Close()
		return nil, fmt.Errorf("master key: %w", err)
	}
	return &App{
		Cfg:      cfg,
		Store:    st,
		Ring:     ring,
		Vault:    vault.New(st, ring),
		Admin:    auth.NewAdmin(st, ring),
		Sessions: auth.NewSessions(st, cfg.SessionIdle, cfg.SessionMax),
		Tokens:   tokens.NewService(st),
		Audit:    audit.NewLogger(st),
		Version:  version,
	}, nil
}

// Close closes the database.
func (a *App) Close() error { return a.Store.Close() }
