package web

import "strings"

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

// snippets returns the consumer recipes keyed "github", "compose" and "curl",
// with baseURL (trailing slash removed) filled in.
func snippets(baseURL string) map[string]string {
	base := strings.TrimRight(baseURL, "/")
	fill := func(s string) string { return strings.ReplaceAll(s, "{{BASE}}", base) }
	return map[string]string{
		"github":  fill(githubSnippet),
		"compose": fill(composeSnippet),
		"curl":    fill(curlSnippet),
	}
}
