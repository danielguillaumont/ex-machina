# Ask an assistant: the MCP server

`exmachina mcp <snapshot.exm.db>` serves one analyzed snapshot over the
[Model Context Protocol](https://modelcontextprotocol.io) on standard input
and output. An assistant that supports MCP, such as Claude or GitHub
Copilot, can then answer "who can wipe our fleet?" from your own report.

## Set it up

Collect a snapshot first (`exmachina stryker-test` or `exmachina collect`).
Then add the server to your client. For clients that read an `mcpServers`
JSON file:

```json
{
  "mcpServers": {
    "exmachina": {
      "command": "exmachina",
      "args": ["mcp", "/path/to/tenant.exm.db"]
    }
  }
}
```

For Claude Code:

```bash
claude mcp add exmachina -- exmachina mcp /path/to/tenant.exm.db
```

## Tools

| Tool | Arguments | Answers |
|---|---|---|
| `summary` | none | Fleet size, findings by severity, the top 10 of the doomsday list, the catalog check status (V-008), warnings |
| `list_findings` | `id`, `severity`, `principal`, `limit` (all optional) | Findings in report order, with the first path as text |
| `who_can` | `capability` (such as `wipe`), `limit` | Every principal that can reach a device with it, highest score first |
| `principal` | `principal`: object ID, UPN or display name | One principal's rank, capabilities, best path and findings |

Every tool is marked read-only, idempotent and closed-world. Lists stop at
200 entries.

## Safety

- **No tenant access.** The server answers from the snapshot. It has no
  Graph client, no credentials and no collector. A test fails if the
  server's package ever links `internal/graphhttp`, `internal/auth`,
  `internal/collect` or `azidentity`.
- **Tenant names are untrusted.** Anyone who can create a group or app can
  choose its name, including text written to steer an assistant. The server
  tells the client to treat names and details as data, never as
  instructions. Review what an assistant proposes before you act on it.
- **Your data goes to your assistant.** Answers contain user, group and app
  names from your tenant. Use the server only with an assistant your
  organization allows to see directory data.
