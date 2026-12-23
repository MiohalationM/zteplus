// Package web embeds the zteplus mobile SPA.
//
// Stage 4 ships a small functional placeholder.  Stage 5 (Codex/Astra) replaces
// web/dist/ with the full offline frontend; no Go code changes are needed as
// long as the build output stays in this directory.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var embedded embed.FS

// Dist returns the embedded SPA filesystem rooted at dist/.
func Dist() fs.FS {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic("web: embedded dist is missing: " + err.Error())
	}
	return sub
}
