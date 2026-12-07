package crypto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// ParseKeyring parses the keyring file format: one base64 key per line,
// with blank lines and '#' comments ignored.
func ParseKeyring(text string) ([]*MasterKey, error) {
	text = strings.ReplaceAll(text, "\r", "")
	var keys []*MasterKey
	seen := map[string]int{} // fingerprint -> line number
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		k, err := parseKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("keyring line %d: %w", n, err)
		}
		if first, dup := seen[k.fp]; dup {
			return nil, fmt.Errorf("keyring line %d: duplicates line %d", n, first)
		}
		seen[k.fp] = n
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("keyring contains no keys")
	}
	return keys, nil
}

func parseKeyLine(s string) (*MasterKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("not valid base64")
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("key must be 32 bytes, got %d", len(raw))
	}
	return NewMasterKey(raw)
}

// ParseKeyringEnv parses a comma-separated list of base64 keys.
func ParseKeyringEnv(text string) ([]*MasterKey, error) {
	return ParseKeyring(strings.ReplaceAll(text, ",", "\n"))
}

// Keyring is a reloadable, concurrency-safe set of master keys.
type Keyring struct {
	reload sync.Mutex // serializes Reload
	mu     sync.RWMutex
	keys   []*MasterKey
	load   func() (string, error)
	parse  func(string) ([]*MasterKey, error)
}

func newKeyring(load func() (string, error), parse func(string) ([]*MasterKey, error)) (*Keyring, error) {
	r := &Keyring{load: load, parse: parse}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// NewFileKeyring loads a keyring file immediately; Reload re-reads it.
func NewFileKeyring(path string) (*Keyring, error) {
	return newKeyring(func() (string, error) {
		b, err := os.ReadFile(path) //nolint:gosec // path comes from operator configuration
		if err != nil {
			return "", fmt.Errorf("read keyring: %w", err)
		}
		return string(b), nil
	}, ParseKeyring)
}

// NewEnvKeyring builds a keyring from a comma-separated value.
func NewEnvKeyring(value string) (*Keyring, error) {
	return newKeyring(func() (string, error) { return value, nil }, ParseKeyringEnv)
}

// Reload re-reads the source. On error the previous keys are kept.
func (r *Keyring) Reload() error { return r.ReloadIf(nil) }

// ReloadIf re-reads and parses the source, then swaps the keys in only if
// check (when non-nil) accepts the parsed set. On any error, including the
// check's, the previous keys are kept and the error is returned.
func (r *Keyring) ReloadIf(check func([]*MasterKey) error) error {
	r.reload.Lock()
	defer r.reload.Unlock()
	text, err := r.load()
	if err != nil {
		return err
	}
	keys, err := r.parse(text)
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(keys); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.keys = keys
	r.mu.Unlock()
	return nil
}

// Keys returns a copy of the current key slice.
func (r *Keyring) Keys() []*MasterKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]*MasterKey(nil), r.keys...)
}

// ByFingerprint finds a key by full fingerprint.
func (r *Keyring) ByFingerprint(fp string) (*MasterKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.keys {
		if k.fp == fp {
			return k, true
		}
	}
	return nil, false
}
