package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"athena/internal/app"
	"athena/internal/audit"
)

// runDisable2FA turns two-factor off without credentials. It is a no-op
// (and writes no audit entry) when 2FA is not enabled.
func runDisable2FA(ctx context.Context, a *app.App) error {
	_, err := disable2FA(ctx, a)
	return err
}

// disable2FA reports whether 2FA was enabled and has now been turned off.
func disable2FA(ctx context.Context, a *app.App) (bool, error) {
	on, err := a.Admin.TOTPEnabled(ctx)
	if err != nil || !on {
		return false, err
	}
	if err := a.Admin.ForceDisableTOTP(ctx); err != nil {
		return false, err
	}
	return true, a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.TOTPDisabled})
}

// runBackup writes a consistent copy of the database to dest (mode 0600).
// It refuses to overwrite an existing file.
func runBackup(ctx context.Context, a *app.App, dest string) error {
	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite", dest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if fi, err := os.Stat(filepath.Dir(dest)); err != nil || !fi.IsDir() {
		return fmt.Errorf("destination directory %s does not exist", filepath.Dir(dest))
	}
	if _, err := a.Store.DB.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("backup to %s: %w", dest, err)
	}
	if err := os.Chmod(dest, 0o600); err != nil {
		return err
	}
	return a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.BackupCreated,
		Meta: map[string]any{"path": dest}})
}
