# BloodHound OpenGraph schemas (vendored)

`schema.json`, `node.json`, `edge.json` and `metadata.json` are copied
unchanged from SpecterOps BloodHound **v9.10.1**,
`packages/go/chow/payload/jsonschema/` (fetched 2026-12-01). The licence is
Apache-2.0; see `LICENSE` in this directory.

| File | SHA-256 |
|---|---|
| edge.json | e0f8d140790568a447639195bd946eb00ab07247f490347f89748d9ad0a9e427 |
| metadata.json | fd7de4a112994fc6a6e7b2ad5c8bb2da0ef4098784566d3ad4fbd71057734c76 |
| node.json | 05cb8b1e875a0c22207939fa57af67737b6cb597b972896e46b9931bd179c591 |
| schema.json | a1c0337f07a4679eeb1781918127167f9f5d872055b32edfad4093cbd552d054 |

BloodHound validates `metadata`, each node and each edge separately against
these files, so the tests do the same (`internal/opengraph/opengraph_test.go`).
To move to a newer BloodHound, fetch the files from the new tag, update this
table and `docs/research/opengraph.md`, and run `go test ./internal/opengraph`.
