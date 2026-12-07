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
	if err := a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.TOTPDisabled}); err != nil {
		return true, fmt.Errorf("two-factor authentication WAS disabled, but the audit write failed: %w", err)
	}
	return true, nil
}

// runBackup writes a consistent copy of the database to dest (mode 0600).
// It refuses to overwrite an existing file.
func runBackup(ctx context.Context, a *app.App, dest string) error {
	// Create the destination exclusively with 0600 first: this atomically
	// refuses existing files and symlinks, and the data is never readable by
	// others while it is written.
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // dest is the operator-supplied CLI argument, not remote input
	switch {
	case errors.Is(err, os.ErrExist):
		return fmt.Errorf("%s already exists; refusing to overwrite", dest)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("destination directory %s does not exist", filepath.Dir(dest))
	case err != nil:
		return fmt.Errorf("create %s: %w", dest, err)
	}
	f.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(dest) //nolint:gosec // operator-supplied CLI path
		}
	}()
	if _, err := a.Store.DB.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("backup to %s: %w", dest, err)
	}
	if err := os.Chmod(dest, 0o600); err != nil { //nolint:gosec // operator-supplied CLI path
		return err
	}
	if fi, serr := os.Stat(dest); serr != nil || fi.Mode().Perm() != 0o600 { //nolint:gosec // operator-supplied CLI path
		return fmt.Errorf("backup %s does not have mode 0600", dest)
	}
	ok = true // the backup is complete; keep it even if the audit write fails
	if err := a.Audit.Log(ctx, nil, audit.Entry{ActorType: audit.ActorCLI, Event: audit.BackupCreated,
		Meta: map[string]any{"path": dest}}); err != nil {
		return fmt.Errorf("backup written to %s but audit write failed: %w", dest, err)
	}
	return nil
}
