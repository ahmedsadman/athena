package dotenv

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseWindowsFile(t *testing.T) {
	r := Parse([]byte("\xEF\xBB\xBFexport A=1\r\nB=\r\nC = spaced   \r\n# c\r\nD=\"x\ny\"\r\n"))
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %+v", r.Errors)
	}
	want := map[string]string{"A": "1", "B": "", "C": "spaced", "D": "x\ny"}
	if got := r.Map(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestParseNoInterpolation(t *testing.T) {
	for _, in := range []string{"A=${B}", `A="${B}"`, "A='${B}'", "B=x\nA=${B}"} {
		r := Parse([]byte(in))
		if len(r.Errors) != 0 {
			t.Fatalf("%q: %+v", in, r.Errors)
		}
		if got := r.Map()["A"]; got != "${B}" {
			t.Errorf("%q: A=%q", in, got)
		}
	}
}

func TestParseInlineComment(t *testing.T) {
	cases := map[string]string{
		"A=b # c":          "b",
		"A=b#c":            "b#c",
		"A='b # c'":        "b # c",
		`A="b # c" # tail`: "b # c",
		"A= # c":           "",
	}
	for in, want := range cases {
		r := Parse([]byte(in))
		if len(r.Errors) != 0 {
			t.Fatalf("%q: %+v", in, r.Errors)
		}
		if got := r.Map()["A"]; got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestParseEscapes(t *testing.T) {
	r := Parse([]byte(`A="a\nb\tc\"d\\e\$f\qg"` + "\n" + `B='a\nb'`))
	if len(r.Errors) != 0 {
		t.Fatal(r.Errors)
	}
	m := r.Map()
	if m["A"] != "a\nb\tc\"d\\e$f\\qg" {
		t.Errorf("A=%q", m["A"])
	}
	if m["B"] != `a\nb` {
		t.Errorf("B=%q", m["B"])
	}
}

func TestParseSingleQuoteMultiline(t *testing.T) {
	r := Parse([]byte("A='x\ny'\nB=1"))
	if len(r.Errors) != 0 || r.Map()["A"] != "x\ny" || r.Map()["B"] != "1" {
		t.Errorf("%+v", r)
	}
	if r.Pairs[1].Line != 3 {
		t.Errorf("line = %d", r.Pairs[1].Line)
	}
}

func TestParseErrorsWithLineNumbers(t *testing.T) {
	r := Parse([]byte("GOOD=1\nbad-key=2\nNOEQ\nX=\"open\nY=1\n"))
	var lines []int
	for _, e := range r.Errors {
		lines = append(lines, e.Line)
		for _, secret := range []string{"open", "=2"} {
			if strings.Contains(e.Msg, secret) {
				t.Errorf("msg leaks value text: %q", e.Msg)
			}
		}
	}
	if !reflect.DeepEqual(lines, []int{2, 3, 4}) {
		t.Fatalf("error lines = %v (%+v)", lines, r.Errors)
	}
	if r.Errors[1].Msg != "expected KEY=value" || r.Errors[2].Msg != "unterminated quote" {
		t.Errorf("msgs: %+v", r.Errors)
	}
	if m := r.Map(); m["GOOD"] != "1" || len(m) != 1 {
		t.Errorf("map: %v", m)
	}
}

func TestParseTrailingGarbageAfterQuote(t *testing.T) {
	r := Parse([]byte(`A="x" junk-secret` + "\nB=1"))
	if len(r.Errors) != 1 || r.Errors[0].Line != 1 || strings.Contains(r.Errors[0].Msg, "junk") {
		t.Errorf("%+v", r.Errors)
	}
	if r.Map()["B"] != "1" {
		t.Error("B lost")
	}
}

func TestParseDuplicate(t *testing.T) {
	r := Parse([]byte("A=1\nA=2"))
	if len(r.Errors) != 1 || r.Errors[0].Line != 2 || r.Errors[0].Msg != "duplicate key (also on line 1)" {
		t.Errorf("%+v", r.Errors)
	}
	if r.Map()["A"] != "1" {
		t.Errorf("map %v", r.Map())
	}
}

func TestParseValueTooLarge(t *testing.T) {
	r := Parse([]byte("A=" + strings.Repeat("x", 65537)))
	if len(r.Errors) != 1 || len(r.Pairs) != 0 {
		t.Fatalf("%+v", r.Errors)
	}
	if strings.Contains(r.Errors[0].Msg, "xxxx") {
		t.Error("leak")
	}
}

func TestParseUnterminatedQuoteConsumesRest(t *testing.T) {
	in := "A=1\nPEM=\"-----BEGIN KEY-----\nQUJDREVGRw==\nSECRETLINE=\nAbc123xyz==\n-----END KEY-----\n"
	r := Parse([]byte(in))
	if len(r.Errors) != 1 || r.Errors[0].Line != 2 || r.Errors[0].Msg != "unterminated quote" {
		t.Fatalf("errors: %+v", r.Errors)
	}
	if len(r.Pairs) != 1 || r.Pairs[0].Key != "A" {
		t.Errorf("pairs: %+v", r.Pairs)
	}
}
