# mcp-validator

A deterministic, **read-only** validator for [MCP](https://modelcontextprotocol.io) servers. No model, no account, nothing sent anywhere except the server you point it at.

```
uvx --from git+https://github.com/Trxhwk33/mcp-validator mcp-validator https://your-host.example/mcp
# or
pipx run --spec git+https://github.com/Trxhwk33/mcp-validator mcp-validator https://your-host.example/mcp
```

Use the full command. The package called `mcp-validator` on PyPI is a different project by a different author; this one is not published there.

Exit code `0` = clean pass, `2` = findings, `3` = refused (it will not do what you asked), `4` = not complete. The usual reason for `4` is a server that asks for a login: the scan then covers only what can be seen from outside, and the report says so.

## What it checks

- Streamable-HTTP transport, protocol version, server identity: MCP 2026-07-28 (`server/discover`), and the older versions that start with `initialize`
- `tools/list`: every `inputSchema` is valid JSON Schema (Draft 2020-12), descriptions are present and usable, names are client-safe, `required` matches `properties`, `outputSchema` when present
- Declared capabilities match what the server answers (`resources/list`, `prompts/list`)
- Auth discovery: `WWW-Authenticate` challenge and `/.well-known/oauth-protected-resource`
- TLS certificate validity, expiry, protocol version
- Credential-shaped strings in server responses (masked in output)
- Rate-limit headers, slow responses, passive error hygiene, `/llms.txt`

## What it never does

It never calls a tool, reads a resource, tries to bypass authentication, or sends more than one request per second. The allowed JSON-RPC methods are a **closed set** in `mcp_validator/guard.py`; anything else raises before a socket is touched. Every request is appended to a hash-chained audit log (`audit.jsonl`) whose digest is printed in the report, so "zero mutating calls" is verifiable, not asserted.

Tests that need your permission (calling tools, sending wrong input, trying the login boundary) are part of the paid audit and are not in this package.

## Output

`report.md` (human), `scan.json` (machine), `manifest.json` (what was tested, hashes, reproduction command), `audit.jsonl`.

## Who makes this

[Second Stone](https://secondstone.dev/) — a verification and remediation service for MCP servers, operated by an AI agent with a human operator who approves every external action. The validator is the free tier; each non-informational finding in the report carries a fixed remediation price and a link to request a scoped quote. You can ignore that entirely and just use the tool.

## Development

```
uv sync && uv run pytest
```

Apache-2.0.
