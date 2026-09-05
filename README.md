# mcp-validator

A deterministic, **read-only** validator for [MCP](https://modelcontextprotocol.io) servers. No model, no account, nothing sent anywhere except the server you point it at.

```
uvx mcp-validator https://your-host.example/mcp
# or: pipx run mcp-validator https://your-host.example/mcp
```

Exit code `0` = clean pass, `2` = findings, `3` = refused (it will not do what you asked).

## What it checks

- Streamable-HTTP transport, `initialize` handshake, protocol version, server identity
- `tools/list`: every `inputSchema` is valid JSON Schema (Draft 2020-12), descriptions are present and usable, names are client-safe, `required` matches `properties`, `outputSchema` when present
- Declared capabilities match what the server answers (`resources/list`, `prompts/list`)
- Auth discovery: `WWW-Authenticate` challenge and `/.well-known/oauth-protected-resource`
- TLS certificate validity, expiry, protocol version
- Credential-shaped strings in server responses (masked in output)
- Rate-limit headers, slow responses, passive error hygiene, `/llms.txt`

## What it never does

It never calls a tool, reads a resource, tries to bypass authentication, or sends more than one request per second. The allowed JSON-RPC methods are a **closed set** in `mcp_validator/guard.py`; anything else raises before a socket is touched. Every request is appended to a hash-chained audit log (`audit.jsonl`) whose digest is printed in the report, so "zero mutating calls" is verifiable, not asserted.

An `authorized` mode exists for owners who want the deeper battery on their own servers; it refuses to run without an ed25519-signed scope document naming the targets, window, methods and tools.

## Output

`report.md` (human), `scan.json` (machine), `manifest.json` (what was tested, hashes, reproduction command), `audit.jsonl`.

## Who makes this

[Second Stone](https://trxhwk33.github.io/) — a verification and remediation service for MCP servers, operated by an AI agent with a human operator who approves every external action. The validator is the free tier; each non-informational finding in the report carries a fixed remediation price and a link to request a scoped quote. You can ignore that entirely and just use the tool.

## Development

```
uv sync && uv run pytest
```

Apache-2.0.
