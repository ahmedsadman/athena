package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(map[string]string{"ATHENA_BASE_URL": "https://athena.example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.DataDir != "/data" || c.MasterKeyFile != "/run/secrets/athena/master.keys" {
		t.Fatalf("bad defaults: %+v", c)
	}
	if c.AuditRetention != 365*24*time.Hour || c.SessionIdle != 30*time.Minute || c.SessionMax != 12*time.Hour {
		t.Fatalf("bad durations: %+v", c)
	}
	if c.DBPath() != "/data/athena.db" {
		t.Fatalf("DBPath = %q", c.DBPath())
	}
	if c.UsesEnvKey() || c.InsecureCookies {
		t.Fatalf("unexpected flags: %+v", c)
	}
}

func TestLoadRequiresBaseURL(t *testing.T) {
	_, err := Load(env(nil))
	if err == nil || !strings.Contains(err.Error(), "ATHENA_BASE_URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRejectsBadBaseURL(t *testing.T) {
	for _, u := range []string{"athena.example.com", "ftp://x.example.com", "https://x.example.com/app", "https://"} {
		if _, err := Load(env(map[string]string{"ATHENA_BASE_URL": u})); err == nil {
			t.Fatalf("expected error for %q", u)
		}
	}
	if _, err := Load(env(map[string]string{"ATHENA_BASE_URL": "http://localhost:8080/"})); err != nil {
		t.Fatalf("trailing slash should be ok: %v", err)
	}
}

func TestLoadRejectsBothKeySources(t *testing.T) {
	_, err := Load(env(map[string]string{
		"ATHENA_BASE_URL":        "https://a.example.com",
		"ATHENA_MASTER_KEY":      "abc",
		"ATHENA_MASTER_KEY_FILE": "/tmp/keys",
	}))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadEnvKeyAlone(t *testing.T) {
	c, err := Load(env(map[string]string{"ATHENA_BASE_URL": "https://a.example.com", "ATHENA_MASTER_KEY": "abc"}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.UsesEnvKey() || c.MasterKeyEnv != "abc" {
		t.Fatalf("%+v", c)
	}
}

func TestLoadTrustedProxies(t *testing.T) {
	c, err := Load(env(map[string]string{"ATHENA_BASE_URL": "https://a.example.com", "ATHENA_TRUSTED_PROXIES": "172.16.0.0/12, 10.0.0.4"}))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("10.0.0.4/32")}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[0] != want[0] || c.TrustedProxies[1] != want[1] {
		t.Fatalf("got %v", c.TrustedProxies)
	}
	if _, err := Load(env(map[string]string{"ATHENA_BASE_URL": "https://a.example.com", "ATHENA_TRUSTED_PROXIES": "nope"})); err == nil {
		t.Fatal("expected error for bad proxy")
	}
}

func TestLoadBadDuration(t *testing.T) {
	_, err := Load(env(map[string]string{"ATHENA_BASE_URL": "https://a.example.com", "ATHENA_SESSION_IDLE": "soon"}))
	if err == nil || !strings.Contains(err.Error(), "ATHENA_SESSION_IDLE") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRetentionAndCookies(t *testing.T) {
	c, err := Load(env(map[string]string{"ATHENA_BASE_URL": "http://localhost", "ATHENA_AUDIT_RETENTION_DAYS": "7", "ATHENA_INSECURE_COOKIES": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.AuditRetention != 7*24*time.Hour || !c.InsecureCookies {
		t.Fatalf("%+v", c)
	}
	for _, k := range []string{"ATHENA_AUDIT_RETENTION_DAYS", "ATHENA_INSECURE_COOKIES"} {
		if _, err := Load(env(map[string]string{"ATHENA_BASE_URL": "http://localhost", k: "x"})); err == nil || !strings.Contains(err.Error(), k) {
			t.Fatalf("%s: err = %v", k, err)
		}
	}
}

func TestLoadRetentionUpperBound(t *testing.T) {
	load := func(v string) (Config, error) {
		return Load(env(map[string]string{"ATHENA_BASE_URL": "http://localhost", "ATHENA_AUDIT_RETENTION_DAYS": v}))
	}
	if _, err := load("999999"); err == nil || !strings.Contains(err.Error(), "ATHENA_AUDIT_RETENTION_DAYS") {
		t.Fatalf("999999: err = %v", err)
	}
	c, err := load("36500")
	if err != nil || c.AuditRetention != 36500*24*time.Hour {
		t.Fatalf("36500: %v %v", c.AuditRetention, err)
	}
}
