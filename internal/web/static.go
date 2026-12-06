package web

import "embed"

// StaticFS contains the embedded static assets (CSS, JS, icons) served under /static/.
//
//go:embed static
var StaticFS embed.FS
