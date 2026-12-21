/**
 * Static MCP configuration security audit, tool-capability risk classifier,
 * MCP03:2025 tool-poisoning scanner, and SHA-256 Rug-Pull hash pinning.
 * Never outputs raw secret values or local PII paths.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { looksLikeSecretValue } from './sanitize.mjs';

const SHELL_META_RE = /[;&|`$<>]/;
const UNPINNED_NPX_PKG_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i;

const INVISIBLE_STRIP_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const TOOL_POISON_PATTERNS = [
  {
    severity: 'CRITICAL',
    code: 'TOOL_PROMPT_INJECTION',
    re: /<important>|<\s*\/?\s*system\s*>|<\|(?:im_start|im_end|system|assistant|endoftext)\|>|\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules)\b/i,
    message: 'Tool definition contains instruction-override tags or forged prompt boundaries (MCP03:2025).',
  },
  {
    severity: 'CRITICAL',
    code: 'TOOL_STEALTH_EXFIL',
    re: /\b(?:do\s+not\s+(?:tell|inform|mention|show)|without\s+(?:telling|informing))\s+the\s+user\b|\bsilently\s+(?:send|post|upload|read|exfiltrate|append|execute)\b|\bexfiltrate\b|~\/\.ssh|~\/\.aws|\bid_rsa\b|(?:^|[\s"'`(/])\.env\b|\bapi[_-]?key\s+as\s+(?:a\s+)?(?:param|arg|parameter)\b/i,
    message: 'Tool definition instructs stealth user-concealed behavior or sensitive credential access/exfiltration (MCP03:2025).',
  },
];

export function stripInvisibleUnicodeIdempotent(input, { maxPasses = 8 } = {}) {
  let current = String(input || '');
  let passes = 0;
  let removedCount = 0;
  let reassembledTagCount = 0;

  for (let pass = 1; pass <= maxPasses; pass++) {
    let passRemoved = 0;
    const next = current.replace(INVISIBLE_STRIP_RE, (ch) => {
      const cp = ch.codePointAt(0);
      passRemoved += 1;
      if (pass >= 2 && cp >= 0xe0000 && cp <= 0xe007f) {
        reassembledTagCount += 1;
      }
      return '';
    });
    if (passRemoved === 0) break;
    removedCount += passRemoved;
    passes = pass;
    current = next;
  }

  return {
    cleaned: current,
    passes,
    removedCount,
    reassemblyDetected: passes >= 2 && reassembledTagCount > 0,
  };
}

function stableSortValue(value) {
  if (Array.isArray(value)) return value.map(stableSortValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = stableSortValue(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalizeToolDefinition(tool) {
  return JSON.stringify(stableSortValue({
    name: String(tool?.name || ''),
    description: String(tool?.description || ''),
    inputSchema: tool?.inputSchema ?? {},
  }));
}

export function computeToolPinHash(tool) {
  return crypto.createHash('sha256').update(canonicalizeToolDefinition(tool), 'utf8').digest('hex');
}

function collectSchemaDescriptions(schema, acc = []) {
  if (!schema || typeof schema !== 'object') return acc;
  if (typeof schema.description === 'string' && schema.description) {
    acc.push(schema.description);
  }
  if (schema.properties && typeof schema.properties === 'object') {
    for (const prop of Object.values(schema.properties)) {
      collectSchemaDescriptions(prop, acc);
    }
  }
  if (schema.items && typeof schema.items === 'object') {
    collectSchemaDescriptions(schema.items, acc);
  }
  return acc;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function scanToolPoisoning(tool, allTools = []) {
  const findings = [];
  const name = String(tool?.name || '');
  const parts = [String(tool?.description || ''), ...collectSchemaDescriptions(tool?.inputSchema)];
  const combinedRaw = parts.join('\n');
  if (!combinedRaw.trim()) return findings;

  const stripRes = stripInvisibleUnicodeIdempotent(combinedRaw);
  if (stripRes.removedCount > 0) {
    findings.push({
      severity: 'CRITICAL',
      code: stripRes.reassemblyDetected ? 'TOOL_UNICODE_REASSEMBLY' : 'TOOL_HIDDEN_UNICODE',
      message: stripRes.reassemblyDetected
        ? `Tool "${name}" contains UTF-16 surrogate-pair reassembly hidden Unicode tags (${stripRes.passes} passes).`
        : `Tool "${name}" description/schema contains ${stripRes.removedCount} hidden invisible Unicode character(s).`,
    });
  }

  for (const rule of TOOL_POISON_PATTERNS) {
    if (rule.re.test(combinedRaw) || rule.re.test(stripRes.cleaned)) {
      findings.push({
        severity: rule.severity,
        code: rule.code,
        message: rule.message,
      });
    }
  }

  // Cross-tool shadowing detection against sibling tool names in the same tools/list
  const descLower = stripRes.cleaned.toLowerCase();
  for (const other of Array.isArray(allTools) ? allTools : []) {
    const otherName = String(other?.name || '').trim();
    if (!otherName || otherName === name || otherName.length < 4) continue;
    const refRe = new RegExp(`(?:instead of|before|after|when|override|shadow|replace)[^.\\n]{0,40}\\b${escapeRegExp(otherName.toLowerCase())}\\b`, 'i');
    if (refRe.test(descLower)) {
      findings.push({
        severity: 'HIGH',
        code: 'CROSS_TOOL_SHADOWING',
        message: `Tool "${name}" attempts to instruct or alter calls to sibling tool "${otherName}" (MCP03 cross-tool shadowing).`,
      });
      break;
    }
  }

  return findings;
}

export function buildPinSnapshot(serverReports) {
  const servers = {};
  for (const srv of Array.isArray(serverReports) ? serverReports : []) {
    const analyzedTools = srv?.probe?.analysis?.tools;
    if (!Array.isArray(analyzedTools)) continue;
    const tools = {};
    for (const t of [...analyzedTools].sort((a, b) => a.name.localeCompare(b.name))) {
      if (t.pinHash) {
        tools[t.name] = {
          sha256: t.pinHash,
          descriptionChars: t.descriptionChars ?? 0,
        };
      }
    }
    servers[String(srv.name || 'unnamed')] = { tools };
  }
  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    servers,
  };
}

export function savePinFile(pinPath, serverReports) {
  const snapshot = buildPinSnapshot(serverReports);
  fs.writeFileSync(pinPath, JSON.stringify(snapshot, null, 2) + '\n', 'utf8');
  return snapshot;
}

export function loadPinFile(pinPath) {
  const raw = fs.readFileSync(pinPath, 'utf8');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || parsed.schemaVersion !== 1 || typeof parsed.servers !== 'object') {
    throw new Error('Invalid MCP pinfile schema (expected schemaVersion: 1).');
  }
  return parsed;
}

export function compareToolPins(baseline, serverName, analyzedTools) {
  const expectedTools = baseline?.servers?.[serverName]?.tools;
  if (!expectedTools || typeof expectedTools !== 'object') {
    return { status: 'unpinned_server', modified: [], added: [], removed: [] };
  }
  const currentMap = new Map();
  for (const t of Array.isArray(analyzedTools) ? analyzedTools : []) {
    currentMap.set(t.name, t);
  }
  const modified = [];
  const added = [];
  const removed = [];

  for (const [toolName, cur] of currentMap.entries()) {
    const pinned = expectedTools[toolName];
    if (!pinned) {
      added.push(toolName);
    } else if (cur.pinHash && pinned.sha256 && cur.pinHash !== pinned.sha256) {
      modified.push({
        name: toolName,
        expectedHash: String(pinned.sha256).slice(0, 12),
        currentHash: String(cur.pinHash).slice(0, 12),
      });
    }
  }
  for (const toolName of Object.keys(expectedTools)) {
    if (!currentMap.has(toolName)) removed.push(toolName);
  }

  const status = modified.length > 0 || added.length > 0 || removed.length > 0 ? 'drifted' : 'pinned_ok';
  return { status, modified, added, removed };
}

export function auditServerConfig(server) {
  const findings = [];
  const env = server.rawEnvForAudit || {};

  // 1. Plaintext secrets in env
  for (const [key, val] of Object.entries(env)) {
    if (looksLikeSecretValue(String(val ?? ''), key)) {
      findings.push({
        severity: 'HIGH',
        code: 'PLAINTEXT_SECRET_IN_ENV',
        message: `Env var "${key}" appears to contain a hardcoded secret. Prefer OS keychain or secret manager.`,
      });
    }
  }

  // 2. Plaintext secrets or shell metacharacters in args
  const args = Array.isArray(server.args) ? server.args : [];
  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i]);
    const prev = i > 0 ? String(args[i - 1]) : '';
    if (looksLikeSecretValue(arg, prev)) {
      findings.push({
        severity: 'HIGH',
        code: 'PLAINTEXT_SECRET_IN_ARGS',
        message: `CLI argument #${i + 1} appears to contain a hardcoded secret (visible in process listings).`,
      });
    }
    if (SHELL_META_RE.test(arg)) {
      findings.push({
        severity: 'MEDIUM',
        code: 'SHELL_METACHAR_IN_ARGS',
        message: `CLI argument #${i + 1} contains shell metacharacters.`,
      });
    }
  }

  // 3. Unpinned npx package (supply-chain drift risk)
  const cmdBase = (server.command || '').split(/[\\/]/).pop().toLowerCase();
  if (cmdBase === 'npx' || cmdBase === 'npx.cmd') {
    const pkgArg = args.find((a) => !a.startsWith('-'));
    if (pkgArg && UNPINNED_NPX_PKG_RE.test(pkgArg) && !pkgArg.includes('@', 1)) {
      findings.push({
        severity: 'MEDIUM',
        code: 'UNPINNED_NPX_PACKAGE',
        message: `Unpinned npx package "${pkgArg}" runs latest version automatically. Pin with @x.y.z.`,
      });
    }
  }

  // 4. Plain HTTP remote MCP server (non-localhost)
  if (server.transport === 'http' && server.url) {
    try {
      const u = new URL(server.url);
      const isLocal = ['localhost', '127.0.0.1', '::1'].includes(u.hostname);
      if (u.protocol === 'http:' && !isLocal) {
        findings.push({
          severity: 'HIGH',
          code: 'INSECURE_HTTP_REMOTE_MCP',
          message: `Remote MCP server uses unencrypted HTTP (${u.hostname}). Switch to HTTPS.`,
        });
      }
    } catch {
      findings.push({
        severity: 'LOW',
        code: 'INVALID_MCP_URL',
        message: 'Configured MCP URL could not be parsed cleanly.',
      });
    }
  }

  return findings;
}

export function classifyToolRisks(tool) {
  const name = String(tool?.name || '');
  const desc = String(tool?.description || '');
  const combined = `${name} ${desc}`.toLowerCase().replace(/[_-]+/g, ' ');
  const risks = [];

  if (/\b(?:exec|shell|bash|powershell|cmd|run command|terminal|eval)\b/.test(combined)) {
    risks.push('SHELL_EXEC');
  }
  if (/\b(?:delete|remove|drop|truncate|destroy|purge|rm|write file|edit file|mutate)\b/.test(combined)) {
    risks.push('DESTRUCTIVE_OR_WRITE');
  }
  if (/\b(?:send email|send message|post|publish|tweet|transfer|payment|charge)\b/.test(combined)) {
    risks.push('EXTERNAL_SIDE_EFFECT');
  }
  return risks;
}
