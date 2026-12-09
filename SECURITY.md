# Security Policy

## Scope & Zero-PII Guarantee
`mcp-bloat` is a 100% local, zero-dependency Node.js CLI and stdio MCP server:
- Zero network telemetry, zero analytics, zero cloud uploads.
- Read-only inspection of local MCP client configurations; all home paths, usernames, emails, and detected credential values are redacted before output.
- Generated HTML reports enforce strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline';`) with zero inline JavaScript.

## Reporting a Vulnerability
Please report suspected security issues via GitHub Security Advisories at `https://github.com/augustfu-droid/mcp-bloat/security/advisories/new`. Do not post real credentials or private paths in public issues.
