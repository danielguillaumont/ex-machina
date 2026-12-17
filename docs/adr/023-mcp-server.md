# ADR-023: A read-only MCP server over a snapshot

- Status: accepted
- Date: 2026-12-17

## Context

Security teams now ask assistants questions about their tenants. Microsoft's
MCP Server for IT Admins reads Entra and Intune through Graph, and can write
to Entra after the user confirms. BUILD_PLAN.md planned an Ex Machina MCP
server for Session 5. Without one, an assistant has to parse report files.

## Decision

- `exmachina mcp <snapshot>` serves the report of one snapshot over stdio.
  It loads or computes the analysis offline, exactly as `report` does, and
  answers only from it.
- Four tools: `summary`, `list_findings`, `who_can`, `principal`. Each is
  annotated read-only, idempotent and closed-world.
- SDK: the official Go SDK, `github.com/modelcontextprotocol/go-sdk`
  v1.9.1. It is maintained with the protocol and gives typed tools with
  generated input and output schemas.
- `internal/mcpserver` must not link the Graph client, credentials or
  collectors. A test enforces it with `go list -deps`.
- The server's instructions say tenant names are data, not instructions.

## Alternatives

- **Live Graph access from the server.** It would always be current, but it
  would hold a token and put a tenant one prompt away from the assistant.
  Answering from a snapshot keeps the read-only guarantee simple to check.
- **HTTP transport.** It would need authentication and a listening port.
  stdio runs as a child of the client with the user's own rights.
- **More tools (diff, export).** Left out until someone needs them; four
  tools cover the questions the report answers.
