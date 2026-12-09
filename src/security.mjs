/**
 * Static MCP configuration security audit and tool-capability risk classifier.
 * Never outputs raw secret values.
 */
import { looksLikeSecretValue } from './sanitize.mjs';

const SHELL_META_RE = /[;&|`$<>]/;
const UNPINNED_NPX_PKG_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i;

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
