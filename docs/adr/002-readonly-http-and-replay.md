# ADR-002: Read-only HTTP client, record and replay

- Status: accepted
- Date: 2026-12-01

## Context

Session 1 must never write to a tenant (CLAUDE.md, hard rule 1). It must also
run end to end in tests with no network, against the BlueBook fixtures.

## Decision

### One choke point, allowlist outermost

All Graph traffic goes through `internal/graphhttp.Client`. `New` always wraps
the caller's transport in `readOnlyTransport`, which calls `CheckRequest`
before anything else runs. The stack is:

```
Client -> readOnlyTransport (allowlist) -> [RecordingTransport] -> LiveTransport | ReplayTransport
```

`CheckRequest` allows only:

- `GET https://graph.microsoft.com/{v1.0|beta}/...` with no body, and
- `POST https://graph.microsoft.com/{v1.0|beta}/$batch` with no query, whose
  body decodes strictly (unknown fields and trailing data refused) to 1–20
  inner requests, each `GET`, with a relative URL, no body, no nested
  `$batch`, and no method-override header.

It also refuses non-https schemes, other hosts or ports, user info in the URL,
and `X-HTTP-Method-Override`-style headers. Redirects are never followed.

Two tests keep this honest:

- `allowlist_test.go` lists more than 40 refused request shapes and proves
  refused requests never reach the transport.
- `guard_test.go` parses every non-test Go file in the module and fails if
  code outside `internal/graphhttp` uses `net/http` to build a client or send
  a request.

### Record and replay

A replay **entry** is a JSON object:

```json
{
  "request":  { "method": "GET", "url": "/v1.0/users" },
  "response": { "status": 200, "headers": { "Retry-After": "1" }, "body": { "value": [] } }
}
```

A file holds one entry or an array of entries. `LoadReplay(dir)` reads every
`*.json` file under `dir` in lexical order, and rejects unknown fields so that
fixture typos fail loudly.

**Matching key:** method plus path plus the sorted, decoded query string, with
`$select`, `$top` and `$count` removed. Those parameters change the shape or
page size of a response, not which resource is read. Hand-written fixtures then
don't need to repeat each collector's `$select` list. `@odata.nextLink` URLs
are matched the same way, so paging works by adding one entry per page.

**Batches** are answered by looking up each inner request on its own. Fixtures
never need to know how a collector grouped its requests.

**Sequences:** several entries with the same key are served in order, and the
last one repeats. This lets tests script "429, then 200".

**Recording** (`RecordingTransport`) writes one entry per request, splitting
batches into their inner requests. It never records request headers, so tokens
never reach disk, and keeps only the `Retry-After` response header. It skips
throttled responses. Files are `0600` in a `0700` directory. Recordings contain
real tenant data and must be sanitized before they are committed.

## Alternatives considered

| Option | Why not |
|---|---|
| Allowlist only in collector code | Every new collector would be a chance to forget it. One transport-level check covers all of them, including replay. |
| `go-vcr` or similar cassette library | Matches on exact URLs, which makes hand-written fixtures brittle, and doesn't understand Graph `$batch`. |
| `httptest.Server` for unit tests | Opens loopback sockets. In-memory `RoundTripper` fakes keep unit tests fully offline. |

## Consequences

- Any new HTTP need (for example a non-Graph endpoint) requires changing the
  allowlist, which requires a test proving writes are still refused.
- Ignoring `$select` in replay means a collector that forgets a field still
  passes replay tests. Collector tests therefore assert on the `$select` they
  send (M3).
