// Marshal encoding, and what compose-go (v2.16.2, dotenv/parser.go) does:
//
//   - A literal `$` inside double quotes is written `\$` (equivalently `$$`).
//     expandEscapes rewrites `\$` to `$$` before interpolation, and `$$` is the
//     expansion syntax for a literal dollar, so no variable is looked up.
//     A bare `$` inside double quotes IS interpolated, so we always escape it.
//   - Single-quoted values are literal (no escapes, no interpolation) and DO
//     span lines. One trap: the scanner treats `\'` as an escaped quote, so a
//     single-quoted value ending in a backslash never terminates. Such values
//     use the double-quoted form instead.
//   - Double-quoted values understand \n \r \t \" \\ (plus other Go escapes we
//     avoid by escaping every backslash).
//   - Our own Parse converts CRLF to LF, so a value containing \r is also
//     double-quoted (written as \r) to survive the round trip.
//
// Chosen form: KEY='value' unless the value contains `'`, `\r` or ends in `\`;
// then KEY="escaped" with \\ \" \$ \n \r \t escapes.
package dotenv

import (
	"encoding/json"
	"sort"
	"strings"
)

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func quoteDotenv(v string) string {
	if !strings.ContainsAny(v, "'\r") && !strings.HasSuffix(v, `\`) {
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(v) + `"`
}

// Marshal renders m as a dotenv file with keys sorted.
func Marshal(m map[string]string) []byte {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		b.WriteString(k + "=" + quoteDotenv(m[k]) + "\n")
	}
	return []byte(b.String())
}

// MarshalShell renders m as `export KEY='v'` lines with keys sorted.
func MarshalShell(m map[string]string) []byte {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		b.WriteString("export " + k + "='" + strings.ReplaceAll(m[k], "'", `'\''`) + "'\n")
	}
	return []byte(b.String())
}

// MarshalJSON renders m as a JSON object (encoding/json sorts map keys).
func MarshalJSON(m map[string]string) ([]byte, error) { return json.Marshal(m) }
