package localui

import "embed"

// uiFiles embeds the local wizard. Nothing is fetched from the network: the
// whole UI is four small files inside the binary.
//
//go:embed ui/index.html ui/app.css ui/app.js ui/icon.svg
var uiFiles embed.FS
