package validate

import (
	"strings"
	"testing"
)

func TestValidateNames(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"billing-api", true},
		{"a", true},
		{"9lives", true},
		{"-x", false},
		{"Billing", false},
		{"", false},
		{"a_b", false},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
	}
	for _, c := range cases {
		err := Name("project", c.in)
		if (err == nil) != c.ok {
			t.Errorf("Name(%q) err=%v, want ok=%v", c.in, err, c.ok)
		}
		if err != nil {
			e := err.(*Error)
			if e.Field != "project" || e.Error() != "Use lowercase letters, digits and dashes; start with a letter or digit." {
				t.Errorf("bad error: %+v", e)
			}
		}
	}
}

func TestValidateSecretKey(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"stripe_webhook", true},
		{"STRIPE", true},
		{"_x", true},
		{"stripe-webhook", false},
		{"1A", false},
		{"", false},
		{strings.Repeat("A", 256), true},
		{strings.Repeat("A", 257), false},
	}
	for _, c := range cases {
		err := SecretKey(c.in)
		if (err == nil) != c.ok {
			t.Errorf("SecretKey(%q) err=%v, want ok=%v", c.in, err, c.ok)
		}
		if err != nil && err.Error() != "Use letters, digits and _ ; can't start with a digit." {
			t.Errorf("msg = %q", err.Error())
		}
	}
}

func TestValidateSecretValue(t *testing.T) {
	if err := SecretValue(strings.Repeat("a", 65536)); err != nil {
		t.Errorf("65536 bytes should be ok: %v", err)
	}
	if err := SecretValue(strings.Repeat("a", 65537)); err == nil {
		t.Error("65537 bytes should fail")
	}
	if err := SecretValue("\xff\xfe"); err == nil {
		t.Error("invalid utf8 should fail")
	}
	if err := SecretValue(""); err != nil {
		t.Errorf("empty ok: %v", err)
	}
}

func TestSuggestKey(t *testing.T) {
	cases := map[string]string{
		"stripe-webhook": "STRIPE_WEBHOOK",
		"1abc":           "_1ABC",
		"ok_Key":         "OK_KEY",
		"a b.c":          "A_B_C",
	}
	for in, want := range cases {
		if got := SuggestKey(in); got != want {
			t.Errorf("SuggestKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNormalizeNewlines(t *testing.T) {
	if got := NormalizeNewlines("a\r\nb\r\n\rc"); got != "a\nb\n\rc" {
		t.Errorf("got %q", got)
	}
}
