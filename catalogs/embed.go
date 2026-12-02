// Package catalogs embeds the YAML catalogs in this directory, so the binary
// carries the reviewed, sourced mappings it was built with. The loader and
// validation live in internal/catalog.
package catalogs

import "embed"

// FS holds every *.yaml catalog.
//
//go:embed *.yaml
var FS embed.FS

// HedwigFS holds hedwig/events.yaml: the Windows events that tell the
// Hedwig agent an MDM action reached a canary (internal/hedwig).
//
//go:embed hedwig/events.yaml
var HedwigFS embed.FS
