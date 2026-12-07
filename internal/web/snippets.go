package web

import (
	"html/template"
	"strings"
)

// Consumer recipes shown after creating a token. They are built with
// strings.ReplaceAll on raw constants (not a template engine) so GitHub's
// ${{ ... }} expression syntax survives untouched. They only ever reference
// $ATHENA_TOKEN / secrets.ATHENA_TOKEN, never a real token.

const githubSnippet = `- name: Load secrets from Athena
  shell: bash
  env:
    ATHENA_TOKEN: ${{ secrets.ATHENA_TOKEN }}
  run: |
    set -euo pipefail
    json="$(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "{{BASE}}/api/secrets?format=json")"
    jq -r '.[] | split("\n")[] | select(length > 0) | gsub("%";"%25") | gsub("\r";"%0D") | "::add-mask::" + .' <<<"$json"
    delim="ATHENA_$(openssl rand -hex 16)"
    jq -r --arg d "$delim" 'to_entries[] | "\(.key)<<\($d)\n\(.value)\n\($d)"' <<<"$json" >> "$GITHUB_ENV"
`

const composeSnippet = `curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "{{BASE}}/api/secrets" -o .env
chmod 600 .env && docker compose up -d && rm .env
# or without touching disk:
docker compose --env-file <(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" {{BASE}}/api/secrets) up -d
`

const curlSnippet = `# dotenv (default), json or shell
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "{{BASE}}/api/secrets?format=dotenv"
curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "{{BASE}}/api/secrets?format=json"
# shell: load into the current shell; a failed request stops the script
out="$(curl -fsS -H "Authorization: Bearer $ATHENA_TOKEN" "{{BASE}}/api/secrets?format=shell")" || exit 1
eval "$out"
`

// snippet is one tab of the token snippet dialog.
type snippet struct {
	Key   string        // ?tab= value
	Label string        // tab title
	Hint  template.HTML // fixed markup from this file, never user data
	Body  string
}

// snippetList returns the consumer recipes in tab order (the first is the
// default), with baseURL (trailing slash removed) filled in.
func snippetList(baseURL string) []snippet {
	base := strings.TrimRight(baseURL, "/")
	fill := func(s string) string { return strings.ReplaceAll(s, "{{BASE}}", base) }
	return []snippet{
		{Key: "github", Label: "GitHub Actions", Body: fill(githubSnippet),
			Hint: `One-time setup: add the token as a repository secret under <b>Settings → Secrets → Actions → ATHENA_TOKEN</b>. The snippet reads it as <code>$ATHENA_TOKEN</code>; the real token is never shown here.`},
		{Key: "compose", Label: "docker compose", Body: fill(composeSnippet),
			Hint: `The compose file must consume the variables: use <code>env_file: .env</code> or <code>${KEY}</code> interpolation. Export your token as <code>ATHENA_TOKEN</code> first.`},
		{Key: "curl", Label: "curl", Body: fill(curlSnippet),
			Hint: `Export your token as <code>ATHENA_TOKEN</code> first. The real token is never shown here.`},
	}
}

// snippets returns the recipe bodies keyed by tab ("github", "compose", "curl").
func snippets(baseURL string) map[string]string {
	out := map[string]string{}
	for _, sn := range snippetList(baseURL) {
		out[sn.Key] = sn.Body
	}
	return out
}
