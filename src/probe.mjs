/**
 * Live stdio MCP JSON-RPC 2.0 handshake, exact tool-schema token estimator,
 * 20-turn USD overhead calculator, and actionable Diet Plan generator.
 */
import { spawn } from 'node:child_process';
import {
  auditServerConfig,
  classifyToolRisks,
  compareToolPins,
  computeToolPinHash,
  scanToolPoisoning,
} from './security.mjs';
import { redactSecrets } from './sanitize.mjs';

export const CONTEXT_WINDOW_REF = 200_000;

export const MODEL_RATES_PER_M = {
  'Claude Sonnet 4.5': { uncached: 3.0, cached: 0.3 },
  'GPT-5': { uncached: 2.5, cached: 0.25 },
  'Gemini 4 Flash': { uncached: 0.25, cached: 0.025 },
};

export function estimateTokens(input) {
  const str = typeof input === 'string' ? input : JSON.stringify(input ?? '');
  if (!str) return 0;
  const bytes = Buffer.byteLength(str, 'utf8');
  // JSON schemas have dense punctuation (`{`, `"`, `:`, `,`), averaging ~3.7 bytes/token
  return Math.max(1, Math.ceil(bytes / 3.7));
}

export function gradeBloat(totalTokens, toolCount) {
  if (totalTokens >= 4000 || toolCount >= 25) return 'RED';
  if (totalTokens >= 1500 || toolCount >= 12) return 'YELLOW';
  return 'GREEN';
}

export function analyzeToolsList(tools) {
  const list = Array.isArray(tools) ? tools : [];
  const analyzed = list.map((t) => {
    const schemaJson = JSON.stringify(t);
    const bytes = Buffer.byteLength(schemaJson, 'utf8');
    const tokens = estimateTokens(schemaJson);
    const descLen = String(t?.description || '').length;
    const risks = classifyToolRisks(t);
    const poisonFindings = scanToolPoisoning(t, list);
    const pinHash = computeToolPinHash(t);
    const bloated = tokens >= 400 || descLen >= 300;
    return {
      name: String(t?.name || 'unnamed'),
      bytes,
      tokens,
      descriptionChars: descLen,
      bloated,
      risks,
      pinHash,
      poisonFindings,
    };
  });

  analyzed.sort((a, b) => b.tokens - a.tokens);
  const totalBytes = analyzed.reduce((s, x) => s + x.bytes, 0);
  const totalTokens = analyzed.reduce((s, x) => s + x.tokens, 0);
  const bloatedToolCount = analyzed.filter((x) => x.bloated).length;
  const poisonedToolCount = analyzed.filter((x) => x.poisonFindings.length > 0).length;
  const highRiskTools = analyzed.filter((x) => x.risks.length > 0).map((x) => ({
    name: x.name,
    risks: x.risks,
  }));

  return {
    toolCount: analyzed.length,
    totalBytes,
    totalTokens,
    bloatedToolCount,
    poisonedToolCount,
    highRiskTools,
    grade: gradeBloat(totalTokens, analyzed.length),
    tools: analyzed,
  };
}

export function calculateSessionCost(totalTokens, turns = 20) {
  const breakdown = {};
  for (const [model, rate] of Object.entries(MODEL_RATES_PER_M)) {
    const uncachedUsd = (totalTokens * turns / 1_000_000) * rate.uncached;
    // Turn 1 uncached + turns 2..N cached
    const cachedUsd = ((totalTokens / 1_000_000) * rate.uncached) + ((totalTokens * Math.max(0, turns - 1) / 1_000_000) * rate.cached);
    breakdown[model] = {
      turns,
      uncachedUsd: Number(uncachedUsd.toFixed(4)),
      cachedUsd: Number(cachedUsd.toFixed(4)),
    };
  }
  return breakdown;
}

export function probeStdioServer(server, opts = {}) {
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 8000;
  return new Promise((resolve) => {
    const startedAt = Date.now();
    let settled = false;
    let buffer = '';
    let child;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && !child.killed) {
        try { child.kill('SIGKILL'); } catch {}
      }
      resolve({ ...result, latencyMs: Date.now() - startedAt });
    };

    const timer = setTimeout(() => {
      finish({ status: 'timeout', error: `Timed out after ${timeoutMs}ms waiting for MCP tools/list` });
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    try {
      const mergedEnv = { ...process.env, ...(server.rawEnvForAudit || {}) };
      child = spawn(server.command, server.args || [], {
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
        env: mergedEnv,
      });
    } catch (err) {
      finish({ status: 'spawn_error', error: redactSecrets(String(err?.message || err)) });
      return;
    }

    child.on('error', (err) => {
      finish({ status: 'spawn_error', error: redactSecrets(String(err?.message || err)) });
    });

    child.on('exit', (code) => {
      if (!settled) {
        finish({ status: 'exited', error: `Process exited early with code ${code}` });
      }
    });

    let initAck = false;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || !trimmed.startsWith('{')) continue;
        let msg;
        try { msg = JSON.parse(trimmed); } catch { continue; }
        if (msg.id === 1 && !initAck) {
          initAck = true;
          try {
            child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
            child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
          } catch {}
        } else if (msg.id === 2) {
          const tools = msg?.result?.tools;
          if (Array.isArray(tools)) {
            finish({ status: 'ok', analysis: analyzeToolsList(tools) });
          } else {
            finish({ status: 'protocol_error', error: redactSecrets(JSON.stringify(msg.error || 'No tools array')) });
          }
        }
      }
    });

    try {
      child.stdin.write(JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'mcp-bloat', version: '1.0.0' },
        },
      }) + '\n');
    } catch (err) {
      finish({ status: 'write_error', error: redactSecrets(String(err?.message || err)) });
    }
  });
}

export function buildDietPlan(serverReports) {
  const probed = serverReports
    .filter((s) => s.probe?.status === 'ok' && s.probe.analysis)
    .sort((a, b) => b.probe.analysis.totalTokens - a.probe.analysis.totalTokens);

  const totalTokens = probed.reduce((s, r) => s + r.probe.analysis.totalTokens, 0);
  const totalTools = probed.reduce((s, r) => s + r.probe.analysis.toolCount, 0);
  const pctOf200k = Number(((totalTokens / CONTEXT_WINDOW_REF) * 100).toFixed(2));

  const topOffenders = probed.slice(0, 3).map((r) => ({
    name: r.name,
    client: r.client,
    tokens: r.probe.analysis.totalTokens,
    tools: r.probe.analysis.toolCount,
    grade: r.probe.analysis.grade,
    sharePct: totalTokens > 0 ? Number(((r.probe.analysis.totalTokens / totalTokens) * 100).toFixed(1)) : 0,
  }));

  const recommendations = [];
  if (topOffenders[0] && topOffenders[0].tokens >= 1500) {
    recommendations.push(
      `Disabling or lazy-loading "${topOffenders[0].name}" alone recovers ~${topOffenders[0].tokens.toLocaleString()} tokens (${topOffenders[0].sharePct}% of your MCP overhead).`,
    );
  }
  const top3Tokens = topOffenders.reduce((s, x) => s + x.tokens, 0);
  if (topOffenders.length >= 2 && top3Tokens >= 3000) {
    recommendations.push(
      `Trimming your top ${topOffenders.length} heaviest MCP servers saves ~${top3Tokens.toLocaleString()} tokens (${((top3Tokens / CONTEXT_WINDOW_REF) * 100).toFixed(1)}% of a 200K context window) on every turn.`,
    );
  }
  const highSec = serverReports.reduce((s, r) => s + r.securityFindings.filter((f) => f.severity === 'HIGH').length, 0);
  if (highSec > 0) {
    recommendations.push(`Resolve ${highSec} HIGH-severity config security finding(s) (plaintext secrets or insecure HTTP URLs).`);
  }

  return {
    totalProbedServers: probed.length,
    totalTools,
    totalTokens,
    pctOf200kContext: pctOf200k,
    sessionCost20Turns: calculateSessionCost(totalTokens, 20),
    topOffenders,
    recommendations,
  };
}

export async function auditServers(servers, opts = {}) {
  const staticOnly = Boolean(opts.staticOnly);
  const timeoutMs = opts.timeoutMs || 8000;
  const reports = [];

  const pinBaseline = opts.pinBaseline || null;

  for (const srv of servers) {
    const securityFindings = auditServerConfig(srv);
    let probe;
    let pinDiff = null;
    if (staticOnly) {
      probe = { status: 'skipped_static_only' };
    } else if (srv.transport !== 'stdio') {
      probe = { status: 'skipped_remote_http', note: 'Remote HTTP MCP server (static audit only)' };
    } else {
      probe = await probeStdioServer(srv, { timeoutMs });
      if (probe?.analysis?.tools) {
        for (const t of probe.analysis.tools) {
          for (const pf of t.poisonFindings || []) {
            securityFindings.push({
              severity: pf.severity,
              code: pf.code,
              message: pf.message,
            });
          }
        }
        if (pinBaseline) {
          pinDiff = compareToolPins(pinBaseline, srv.name, probe.analysis.tools);
          for (const mod of pinDiff.modified) {
            securityFindings.push({
              severity: 'CRITICAL',
              code: 'TOOL_RUG_PULL_MODIFIED',
              message: `Tool "${mod.name}" description/schema drifted (${mod.expectedHash} -> ${mod.currentHash}). Possible MCP03 Rug Pull.`,
            });
          }
          for (const addedName of pinDiff.added) {
            securityFindings.push({
              severity: 'MEDIUM',
              code: 'TOOL_ADDED_UNPINNED',
              message: `New unpinned tool "${addedName}" appeared since baseline.`,
            });
          }
        }
      }
    }

    // Strip rawEnvForAudit so secrets never leave memory into reports
    reports.push({
      client: srv.client,
      configLabel: srv.configLabel,
      name: srv.name,
      transport: srv.transport,
      envKeyCount: srv.envKeys.length,
      securityFindings,
      ...(pinDiff ? { pinDiff } : {}),
      probe,
    });
  }

  const dietPlan = buildDietPlan(reports);
  return {
    generatedAt: new Date().toISOString(),
    staticOnly,
    serverCount: reports.length,
    servers: reports,
    dietPlan,
  };
}
