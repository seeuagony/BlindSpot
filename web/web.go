// Package web embeds the interface into the binary.
package web

import "embed"

//go:embed static
var Files embed.FS
