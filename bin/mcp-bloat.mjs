#!/usr/bin/env node
// Zero static imports on purpose: Node < 20 must reach this version guard
// cleanly instead of crashing during ESM static module resolution.
const parts = String(process.versions.node || '0').split('.');
const major = parseInt(parts[0], 10);
if (!Number.isFinite(major) || major < 20) {
  process.stderr.write(
    `mcp-bloat requires Node.js >= 20.0.0 (detected v${process.versions.node}).\n` +
    `Why: relies on Node 20+ built-in ESM and child-process APIs with zero runtime dependencies.\n` +
    `Fix: switch to Node 20+ (e.g. "nvm install 22 && nvm use 22", "brew install node", or https://nodejs.org) and re-run.\n`,
  );
  process.exit(1);
}

import('../src/cli.mjs').catch((err) => {
  process.stderr.write(`mcp-bloat error: ${err && err.message ? err.message : err}\n`);
  process.exit(1);
});
