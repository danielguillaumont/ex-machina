// Package catalogs embeds the YAML catalogs in this directory, so the binary
// carries the reviewed, sourced mappings it was built with. The loader and
// validation live in internal/catalog.
package catalogs

import "embed"

// FS holds every *.yaml catalog.
//
//go:embed *.yaml
var FS embed.FS

// CalebFS holds caleb/caleb.yaml: Caleb's findings and thresholds
// (internal/caleb).
//
//go:embed caleb/caleb.yaml
var CalebFS embed.FS
