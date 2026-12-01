// Package opengraph exports the Ex Machina graph as BloodHound OpenGraph
// payloads (docs/bloodhound.md, ADR-013).
//
// Two payloads are written. The graph payload is an isolated subgraph: every
// node has an EXM_ kind and an "EXM."-prefixed ID, and it sets
// metadata.source_kind so BloodHound can delete it as one data source. The
// links payload has no metadata and only joins AzureHound's AZ nodes to the
// EXM nodes, as the OpenGraph FAQ recommends (docs/research/opengraph.md
// section 6.4).
package opengraph
