# Research notes

Reference notes gathered on 2026-12-01 from Microsoft Learn, the
`microsoftgraph/microsoft-graph-docs-contrib` source, Entra and Intune docs, and
the SpecterOps BloodHound repository. Every fact carries its source URL.
Labels:

- **VERIFIED**: quoted from a Microsoft (or SpecterOps) source.
- **COMMUNITY**: seen only in non-Microsoft sources.
- **UNVERIFIED**: not confirmed. Code that relies on it carries
  `// TODO(verify)` and an entry in [`../verify-list.md`](../verify-list.md).
- **DOC-CONFLICT**: Microsoft sources disagree.

| File | Covers |
|---|---|
| [graph-endpoints.md](graph-endpoints.md) | Graph endpoints, fields, enum values, API versions, paging and throttling for every collector |
| [permissions.md](permissions.md) | Graph permissions, Entra roles and Intune RBAC actions mapped to destructive capabilities; scope semantics; MAA rules |
| [opengraph.md](opengraph.md) | BloodHound OpenGraph JSON format and schemas |

These notes are a snapshot. Microsoft changes Graph beta and Intune often;
re-check a fact against its source before relying on it for a new feature.
