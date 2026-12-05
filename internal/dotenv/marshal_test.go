package dotenv

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	composedotenv "github.com/compose-spec/compose-go/v2/dotenv"
)

var nasty = map[string]string{
	"PEM": "-----BEGIN KEY-----\nabc\n-----END KEY-----\n", "QUOTES": `he said "hi" it's`,
	"DOLLAR": "pa$$word${HOME}$X", "HASH": "a #not comment", "BSLASH": `C:\path\n`, "SPACES": "  padded  ",
	"EMPTY": "", "UNICODE": "ключ🔑", "TRAIL": "x\n\n",
	// extra edge cases
	"TRAILBS": `ends\`, "CR": "a\r\nb", "TAB": "a\tb", "SQBS": `it's \ "x" \`,
	"SQDOL": "it's $HOME ${X} $$ $ \\$", "DQDOL": "$A\r${B}",
}

func TestMarshalRoundTripOwnParser(t *testing.T) {
	for name, enc := range map[string][]byte{"dotenv": Marshal(nasty)} {
		r := Parse(enc)
		if len(r.Errors) != 0 {
			t.Fatalf("%s: errors: %+v\n%s", name, r.Errors, enc)
		}
		if got := r.Map(); !reflect.DeepEqual(got, nasty) {
			t.Errorf("%s: got %q\nwant %q\nencoded:\n%s", name, got, nasty, enc)
		}
	}
}

func TestMarshalRoundTripCompose(t *testing.T) {
	enc := Marshal(nasty)
	got, err := composedotenv.UnmarshalBytesWithLookup(enc, func(string) (string, bool) { return "BAD", true })
	if err != nil {
		t.Fatalf("compose parse: %v\n%s", err, enc)
	}
	for k, want := range nasty {
		if got[k] != want {
			t.Errorf("%s: compose got %q want %q", k, got[k], want)
		}
	}
	if len(got) != len(nasty) {
		t.Errorf("compose got %d keys want %d", len(got), len(nasty))
	}
}

func TestMarshalShellRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	file := filepath.Join(t.TempDir(), "env.sh")
	if err := os.WriteFile(file, MarshalShell(nasty), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, want := range nasty {
		if k == "TRAIL" { // $(…) strips trailing newlines
			continue
		}
		out, err := exec.Command("sh", "-c", `. "$1"; eval "printf %s \"\$$2\""`, "sh", file, k).Output()
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if string(out) != want {
			t.Errorf("%s: sh got %q want %q", k, out, want)
		}
	}
}

func TestMarshalShellFormat(t *testing.T) {
	got := string(MarshalShell(map[string]string{"B": "it's", "A": "x"}))
	want := "export A='x'\nexport B='it'\\''s'\n"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestMarshalSorted(t *testing.T) {
	got := string(Marshal(map[string]string{"B": "2", "A": "1"}))
	if got != "A='1'\nB='2'\n" {
		t.Errorf("got %q", got)
	}
}

func TestMarshalJSONSorted(t *testing.T) {
	b, err := MarshalJSON(map[string]string{"B": "2", "A": "1"})
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	if s != `{"A":"1","B":"2"}` {
		t.Errorf("got %s", s)
	}
	var back map[string]string
	if err := json.Unmarshal(b, &back); err != nil || back["A"] != "1" {
		t.Errorf("bad json: %v", err)
	}
}
