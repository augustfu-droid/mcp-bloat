/**
 * Self-contained, Zero-PII, strict-CSP HTML report for mcp-bloat.
 * Zero inline scripts or event handlers (`default-src 'none'; style-src 'unsafe-inline';`).
 */
import { redactSecrets } from './sanitize.mjs';

function esc(str) {
  return redactSecrets(String(str ?? ''))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export const REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

export function renderHtmlReport(report) {
  const diet = report.dietPlan || {};
  const servers = Array.isArray(report.servers) ? report.servers : [];
  const maxTokens = Math.max(1, ...servers.map((s) => s.probe?.analysis?.totalTokens || 0));

  const rowsHtml = servers.map((s) => {
    const a = s.probe?.analysis;
    const tok = a ? a.totalTokens : 0;
    const tools = a ? a.toolCount : 0;
    const grade = a ? a.grade : (s.probe?.status === 'skipped_static_only' ? 'STATIC' : 'ERR');
    const pctBar = a ? Math.max(3, Math.round((tok / maxTokens) * 100)) : 0;
    const badgeCls = grade === 'RED' ? 'b-red' : grade === 'YELLOW' ? 'b-yel' : grade === 'GREEN' ? 'b-grn' : 'b-dim';

    const secBadges = (s.securityFindings || []).map((f) =>
      `<span class="pill ${f.severity === 'HIGH' ? 'b-red' : 'b-yel'}">${esc(f.severity)}: ${esc(f.code)}</span>`
    ).join(' ');

    const toolListHtml = a && a.tools.length > 0
      ? `<details><summary>Inspect ${a.tools.length} tools (${a.bloatedToolCount} bloated, ${a.highRiskTools.length} risky)</summary><table class="subtbl"><thead><tr><th>Tool</th><th>Tokens</th><th>Bytes</th><th>Flags</th></tr></thead><tbody>${
          a.tools.slice(0, 40).map((t) => `<tr><td><code>${esc(t.name)}</code></td><td>${t.tokens.toLocaleString()}</td><td>${t.bytes.toLocaleString()}</td><td>${
            [t.bloated ? '<span class="pill b-yel">BLOATED</span>' : '', ...t.risks.map((r) => `<span class="pill b-red">${esc(r)}</span>`)].filter(Boolean).join(' ') || '—'
          }</td></tr>`).join('')
        }</tbody></table></details>`
      : `<div class="muted">${esc(s.probe?.error || s.probe?.note || s.probe?.status || 'Not probed')}</div>`;

    return `<div class="card srv">
      <div class="srv-top">
        <div><strong>${esc(s.name)}</strong> <span class="muted">· ${esc(s.client)} · ${esc(s.transport)}</span></div>
        <div><span class="pill ${badgeCls}">${esc(grade)}</span> <strong>${tok.toLocaleString()}</strong> <span class="muted">tokens (${tools} tools)</span></div>
      </div>
      ${a ? `<div class="bar-bg"><div class="bar-fill ${badgeCls}" style="width:${pctBar}%"></div></div>` : ''}
      ${secBadges ? `<div class="sec-row">${secBadges}</div>` : ''}
      ${toolListHtml}
    </div>`;
  }).join('\n');

  const costRows = Object.entries(diet.sessionCost20Turns || {}).map(([m, c]) =>
    `<tr><td>${esc(m)}</td><td>$${c.uncachedUsd.toFixed(4)}</td><td>$${c.cachedUsd.toFixed(4)}</td></tr>`
  ).join('');

  const recsHtml = (diet.recommendations || []).length > 0
    ? `<ul>${diet.recommendations.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>`
    : '<p class="muted">Your MCP setup looks lean and clean.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="${REPORT_CSP}" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCP Bloat Audit Report — Kestrel DevTools</title>
<style>
:root{--bg:#0b0f19;--card:#121a2b;--border:#24324d;--text:#e6edf7;--muted:#8ba0bf;--cyan:#38bdf8;--green:#22c55e;--amber:#f59e0b;--red:#ef4444}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.5}
.wrap{max-width:1040px;margin:0 auto;padding:28px 20px 60px}
h1{margin:0 0 6px;font-size:24px}
.muted{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px}
.kpi{font-size:26px;font-weight:700;color:var(--cyan);margin-top:4px}
.srv{margin-bottom:12px}
.srv-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.bar-bg{height:8px;background:#1e293b;border-radius:99px;margin:10px 0;overflow:hidden}
.bar-fill{height:100%;border-radius:99px}
.b-red{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.45)}
.bar-fill.b-red{background:var(--red);border:none}
.b-yel{background:rgba(245,158,11,.2);color:#fcd34d;border:1px solid rgba(245,158,11,.45)}
.bar-fill.b-yel{background:var(--amber);border:none}
.b-grn{background:rgba(34,197,94,.2);color:#86efac;border:1px solid rgba(34,197,94,.45)}
.bar-fill.b-grn{background:var(--green);border:none}
.b-dim{background:#1e293b;color:var(--muted);border:1px solid var(--border)}
.pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600}
.sec-row{margin:8px 0;display:flex;gap:6px;flex-wrap:wrap}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);font-size:13px}
code{background:#0f172a;padding:1px 5px;border-radius:4px;color:#7dd3fc}
details summary{cursor:pointer;color:var(--cyan);margin-top:8px;font-size:13px}
footer{margin-top:28px;font-size:12px;color:var(--muted);text-align:center}
</style>
</head>
<body>
<div class="wrap">
  <h1>MCP Bloat — Context Window &amp; Security Audit</h1>
  <div class="muted">Generated ${esc(report.generatedAt)} · 100% Local · Zero-PII</div>

  <div class="grid">
    <div class="card"><div class="muted">Servers Discovered</div><div class="kpi">${report.serverCount}</div></div>
    <div class="card"><div class="muted">Total MCP Tools</div><div class="kpi">${(diet.totalTools || 0).toLocaleString()}</div></div>
    <div class="card"><div class="muted">Schema Overhead Tokens</div><div class="kpi">${(diet.totalTokens || 0).toLocaleString()}</div></div>
    <div class="card"><div class="muted">% of 200K Context</div><div class="kpi">${diet.pctOf200kContext || 0}%</div></div>
  </div>

  <div class="card" style="margin-bottom:16px">
    <strong>Diet Plan &amp; Actionable Recommendations</strong>
    ${recsHtml}
    ${costRows ? `<table><thead><tr><th>Model (20-Turn Overhead)</th><th>Uncached</th><th>90% Cached</th></tr></thead><tbody>${costRows}</tbody></table>` : ''}
  </div>

  <h2 style="font-size:18px;margin:20px 0 10px">MCP Obesity Leaderboard</h2>
  ${rowsHtml || '<div class="card muted">No MCP servers found in checked config paths.</div>'}

  <footer>mcp-bloat v1.0.0 · Kestrel DevTools · Zero Telemetry</footer>
</div>
</body>
</html>`;
}
