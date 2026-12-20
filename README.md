# mcp-bloat — Local MCP Context Window & Security Auditor

[![npm version](https://img.shields.io/npm/v/mcp-bloat.svg)](https://www.npmjs.com/package/mcp-bloat)
[![HOL Verified 100/100](https://img.shields.io/badge/HOL%20Awesome%20AI%20Plugins-100%2F100%20Verified-10b981)](https://github.com/hashgraph-online/awesome-ai-plugins/pull/1735)
[![MCP Bloat MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/augustfu-droid/mcp-bloat/badges/score.svg)](https://glama.ai/mcp/servers/augustfu-droid/mcp-bloat)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Find out how many tokens your MCP servers secretly eat before you even say "Hi".**  
> Zero runtime dependencies · 100% local · Zero-PII · Strict CSP HTML report · Built-in stdio MCP server

Connecting 5–8 MCP servers to **Claude Code, Cursor, Codex, Windsurf, or Antigravity** can silently burn **20,000–50,000 tokens (10%–25% of a 200K context window)** on `tools/list` JSON schemas *every single turn* — causing premature context rot and hidden API spend.

## Quick Start

```bash
# Live handshake probe across your installed AI clients (Claude, Cursor, Codex, Windsurf, Antigravity, VS Code)
npx mcp-bloat

# Static config & secret-leak audit only (does not spawn any MCP server)
npx mcp-bloat scan --static-only

# Audit a specific mcp.json or Codex config.toml and generate a visual HTML leaderboard
npx mcp-bloat scan --config ./mcp.json --html ./mcp-bloat-report.html

# Output Zero-PII JSON for CI gates
npx mcp-bloat scan --json

# Run as a zero-dependency stdio MCP server
npx mcp-bloat mcp
```

## What It Audits

1. **Tool-Schema Byte & Estimated Token Bloat**: Performs a clean JSON-RPC 2.0 `initialize` + `tools/list` handshake with strict timeout protection, measures exact UTF-8 schema bytes and estimates tokens offline (`bytes / 3.7`, zero API keys or network calls) per server and per tool, and assigns `GREEN` / `YELLOW` / `RED` bloat grades.
2. **20-Turn Session Cost Estimate**: Shows real uncached vs. 90%-cached dollar overhead across Claude Sonnet 4.5, GPT-5, and Gemini 4 Flash.
3. **Actionable Diet Plan**: Ranks your top offending servers and calculates how much of a 200K context window you recover by disabling or lazy-loading them.
4. **Static Security & Capability Risk Audit**:
   - Flags plaintext secrets in `env` or CLI `args` (never echoing raw secret values)
   - Flags unpinned `npx` packages (`npx -y pkg` without `@version`), shell metacharacters, and unencrypted remote `http://` MCP URLs
   - Tags high-risk tool capabilities (`SHELL_EXEC`, `DESTRUCTIVE_OR_WRITE`, `EXTERNAL_SIDE_EFFECT`)

## Companion Local AI FinOps Tools by Kestrel DevTools

- **[Agent Usage Radar](https://github.com/augustfu-droid/agent-usage-radar)** (`npx agent-usage-radar ui`): Audit local token & credit spend across 38+ AI tools on macOS, Windows & WSL2 (Official MCP Registry).
- **[RulesLint](https://kestreldevtools.site/rules.html)** (`npx rules-lint`): Catch invisible Unicode backdoors, context bloat & rule conflicts across `CLAUDE.md`, `AGENTS.md` & `.cursorrules` (Official MCP Registry).
- **[TokenGuard MCP](https://github.com/augustfu-droid/tokenguard-mcp)** (`npx tokenguard-mcp`): Prompt token budgeting, repo context packing, and secret guard.
- **[CiteTruth](https://kestreldevtools.site/cite.html)** (`npx cite-truth`): Catch AI-hallucinated citations & fake DOIs against Crossref, OpenAlex & arXiv.

## License

MIT — [Kestrel DevTools](https://kestreldevtools.site/)
