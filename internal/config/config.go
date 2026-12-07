// Package config loads Athena's runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMasterKeyFile = "/run/secrets/athena/master.keys"
	maxRetentionDays     = 36500
)

// Config holds the runtime configuration.
type Config struct {
	Listen          string         // ATHENA_LISTEN
	DataDir         string         // ATHENA_DATA_DIR
	MasterKeyFile   string         // ATHENA_MASTER_KEY_FILE
	MasterKeyEnv    string         // ATHENA_MASTER_KEY (raw, comma-separated)
	BaseURL         *url.URL       // ATHENA_BASE_URL
	TrustedProxies  []netip.Prefix // ATHENA_TRUSTED_PROXIES
	AuditRetention  time.Duration  // ATHENA_AUDIT_RETENTION_DAYS
	SessionIdle     time.Duration  // ATHENA_SESSION_IDLE
	SessionMax      time.Duration  // ATHENA_SESSION_MAX
	InsecureCookies bool           // ATHENA_INSECURE_COOKIES
}

// Load reads configuration using getenv (typically os.Getenv).
func Load(getenv func(string) string) (Config, error) {
	str := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := Config{
		Listen:        str("ATHENA_LISTEN", ":8080"),
		DataDir:       str("ATHENA_DATA_DIR", "/data"),
		MasterKeyFile: str("ATHENA_MASTER_KEY_FILE", defaultMasterKeyFile),
		MasterKeyEnv:  strings.TrimSpace(getenv("ATHENA_MASTER_KEY")),
	}

	if c.MasterKeyEnv != "" {
		if strings.TrimSpace(getenv("ATHENA_MASTER_KEY_FILE")) != "" {
			return Config{}, errors.New("config: ATHENA_MASTER_KEY and ATHENA_MASTER_KEY_FILE are both set; use only one")
		}
		c.MasterKeyFile = ""
	}

	raw := strings.TrimSpace(getenv("ATHENA_BASE_URL"))
	if raw == "" {
		return Config{}, errors.New("config: ATHENA_BASE_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Config{}, fmt.Errorf("config: ATHENA_BASE_URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("config: ATHENA_BASE_URL must be an absolute http or https URL")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return Config{}, errors.New("config: ATHENA_BASE_URL must not contain a path, query, fragment or credentials")
	}
	c.BaseURL = u

	if v := strings.TrimSpace(getenv("ATHENA_TRUSTED_PROXIES")); v != "" {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			p, err := parsePrefix(part)
			if err != nil {
				return Config{}, fmt.Errorf("config: ATHENA_TRUSTED_PROXIES: %q: %w", part, err)
			}
			c.TrustedProxies = append(c.TrustedProxies, p)
		}
	}

	days := 365
	if v := strings.TrimSpace(getenv("ATHENA_AUDIT_RETENTION_DAYS")); v != "" {
		days, err = strconv.Atoi(v)
		if err != nil || days < 1 {
			return Config{}, fmt.Errorf("config: ATHENA_AUDIT_RETENTION_DAYS: %q is not a positive integer", v)
		}
		// Larger values overflow time.Duration and would prune everything.
		if days > maxRetentionDays {
			return Config{}, fmt.Errorf("config: ATHENA_AUDIT_RETENTION_DAYS: %d exceeds the maximum of %d (100 years)", days, maxRetentionDays)
		}
	}
	c.AuditRetention = time.Duration(days) * 24 * time.Hour

	if c.SessionIdle, err = duration(getenv, "ATHENA_SESSION_IDLE", 30*time.Minute); err != nil {
		return Config{}, err
	}
	if c.SessionMax, err = duration(getenv, "ATHENA_SESSION_MAX", 12*time.Hour); err != nil {
		return Config{}, err
	}

	if v := strings.TrimSpace(getenv("ATHENA_INSECURE_COOKIES")); v != "" {
		c.InsecureCookies, err = strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("config: ATHENA_INSECURE_COOKIES: %q is not a boolean", v)
		}
	}
	return c, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func duration(getenv func(string) string, key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("config: %s: %q is not a positive duration", key, v)
	}
	return d, nil
}

// DBPath returns the SQLite database path.
func (c Config) DBPath() string { return filepath.Join(c.DataDir, "athena.db") }

// UsesEnvKey reports whether the master key comes from the environment.
func (c Config) UsesEnvKey() bool { return c.MasterKeyEnv != "" }
