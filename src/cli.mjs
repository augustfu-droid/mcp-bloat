import fs from 'node:fs';
import path from 'node:path';
import { discoverMcpConfigs } from './discover.mjs';
import { auditServers } from './probe.mjs';
import { loadPinFile, savePinFile } from './security.mjs';
import { renderHtmlReport } from './report-html.mjs';
import { startMcpServer } from './mcp-server.mjs';

const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

function printHelp() {
  console.log(`mcp-bloat v${VERSION} — Local MCP Context Window & Security Auditor

Usage:
  mcp-bloat [scan] [options]   Audit local MCP configs for token bloat & security issues
  mcp-bloat mcp                Start zero-dependency stdio MCP server

Options:
  --config <path>     Audit a specific mcp.json or Codex config.toml file
  --static-only       Skip spawning stdio MCP servers (config security audit only)
  --pin-write <file>  Save SHA-256 tool-definition baseline hashes (MCP03 Rug-Pull protection)
  --pin-check <file>  Verify live tools/list against baseline hashes (exits 1 on drift or poisoning)
  --json              Output Zero-PII JSON report to stdout
  --html <file>       Write self-contained strict-CSP HTML report to file
  --timeout <ms>      Per-server handshake timeout in ms (default: 8000)
  -v, --version       Print version
  -h, --help          Show help`);
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const opts = { command: 'scan', configPath: null, staticOnly: false, json: false, htmlPath: null, pinWritePath: null, pinCheckPath: null, timeoutMs: 8000 };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') { opts.command = 'help'; return opts; }
    if (a === '-v' || a === '--version') { opts.command = 'version'; return opts; }
    if (a === 'mcp' || a === 'scan') { opts.command = a; continue; }
    if (a === '--static-only') { opts.staticOnly = true; continue; }
    if (a === '--json') { opts.json = true; continue; }
    if (a === '--config' && args[i + 1]) { opts.configPath = args[++i]; continue; }
    if (a === '--html' && args[i + 1]) { opts.htmlPath = args[++i]; continue; }
    if (a === '--pin-write' && args[i + 1]) { opts.pinWritePath = args[++i]; continue; }
    if (a === '--pin-check' && args[i + 1]) { opts.pinCheckPath = args[++i]; continue; }
    if (a === '--timeout' && args[i + 1]) { opts.timeoutMs = Number(args[++i]) || 8000; continue; }
  }
  return opts;
}

function printTextReport(discoveredConfigs, report) {
  const d = report.dietPlan;
  console.log(`\nmcp-bloat v${VERSION} — Local MCP Context & Security Audit (Zero-PII)`);
  console.log(`Configs found: ${discoveredConfigs.length} | Servers: ${report.serverCount} | Mode: ${report.staticOnly ? 'static-only' : 'live-probe'}`);
  console.log('─'.repeat(72));

  if (!report.staticOnly) {
    console.log(`Total MCP Tools: ${d.totalTools} | Schema Overhead: ~${d.totalTokens.toLocaleString()} tokens (${d.pctOf200kContext}% of 200K context)`);
    const sonnet = d.sessionCost20Turns['Claude Sonnet 4.5'];
    if (sonnet) {
      console.log(`20-Turn Overhead (Claude Sonnet 4.5): $${sonnet.uncachedUsd.toFixed(4)} uncached / $${sonnet.cachedUsd.toFixed(4)} cached`);
    }
    console.log('');
  }

  for (const s of report.servers) {
    const a = s.probe?.analysis;
    const tag = a ? `[${a.grade}] ~${a.totalTokens.toLocaleString()} tok (${a.toolCount} tools)` : `[${s.probe?.status || 'n/a'}]`;
    console.log(`• ${s.name} (${s.client}, ${s.transport})  ${tag}`);
    for (const f of s.securityFindings) {
      console.log(`    ! [${f.severity}] ${f.code}: ${f.message}`);
    }
    if (a && a.tools.length > 0) {
      const top = a.tools.slice(0, 3).map((t) => `${t.name} (${t.tokens} tok)`).join(', ');
      console.log(`    Top tools: ${top}`);
    } else if (s.probe?.error) {
      console.log(`    Probe note: ${s.probe.error}`);
    }
  }

  if (d.recommendations.length > 0) {
    console.log('\nDiet Plan Recommendations:');
    for (const r of d.recommendations) console.log(`  -> ${r}`);
  }
  console.log('');
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.command === 'help') { printHelp(); return; }
  if (opts.command === 'version') { console.log(VERSION); return; }
  if (opts.command === 'mcp') { startMcpServer(); return; }

  const { discoveredConfigs, servers } = discoverMcpConfigs({ configPath: opts.configPath });
  const pinBaseline = opts.pinCheckPath ? loadPinFile(path.resolve(opts.pinCheckPath)) : null;
  const report = await auditServers(servers, { staticOnly: opts.staticOnly, timeoutMs: opts.timeoutMs, pinBaseline });

  if (opts.pinWritePath) {
    savePinFile(path.resolve(opts.pinWritePath), report.servers);
  }

  if (opts.htmlPath) {
    const outFile = path.resolve(opts.htmlPath);
    fs.writeFileSync(outFile, renderHtmlReport(report), 'utf8');
  }

  if (opts.json) {
    console.log(JSON.stringify({ discoveredConfigs, ...report }, null, 2));
  } else {
    printTextReport(discoveredConfigs, report);
    if (opts.pinWritePath) console.log(`MCP pin baseline written to: ${opts.pinWritePath}`);
    if (opts.htmlPath) console.log(`HTML report written to: ${opts.htmlPath}`);
  }

  if (opts.pinCheckPath) {
    const hasDriftOrPoison = report.servers.some((s) =>
      s.pinDiff?.status === 'drifted'
      || s.securityFindings.some((f) => f.severity === 'CRITICAL')
    );
    if (hasDriftOrPoison) process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('mcp-bloat error:', err?.message || err);
  process.exit(1);
});
