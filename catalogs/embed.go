// Package catalogs embeds the YAML catalogs in this directory, so the binary
// carries the reviewed, sourced mappings it was built with. The loader and
// validation live in internal/catalog.
package catalogs

import "embed"

// FS holds every *.yaml catalog.
//
//go:embed *.yaml
var FS embed.FS

// WatchFS holds the Watch detection catalog: watch/vocabulary.yaml,
// watch/logs.yaml and watch/rules/*.yaml (internal/watch).
//
//go:embed watch/vocabulary.yaml watch/logs.yaml watch/rules/*.yaml
var WatchFS embed.FS

// CalebFS holds caleb/caleb.yaml: Caleb's findings and thresholds
// (internal/caleb).
//
//go:embed caleb/caleb.yaml
var CalebFS embed.FS

// HedwigFS holds hedwig/events.yaml: the Windows events that tell the
// Hedwig agent an MDM action reached a canary (internal/hedwig).
//
//go:embed hedwig/events.yaml
var HedwigFS embed.FS
