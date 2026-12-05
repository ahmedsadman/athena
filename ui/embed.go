// Package ui embeds the HTML templates and static assets.
package ui

import "embed"

// Templates holds ui/templates/** (layout, pages, partials, dialogs).
//
//go:embed templates
var Templates embed.FS

// Static holds ui/static/** served under /static/.
//
//go:embed static
var Static embed.FS
