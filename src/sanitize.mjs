/**
 * Zero-PII path & secret sanitizer for mcp-bloat.
 * Never embeds real secret prefixes; masks local home paths, emails, and high-entropy credentials.
 */

const SECRET_KEY_RE = /(?:token|secret|key|password|passwd|auth|bearer|credential|cookie|private)/i;
const GENERIC_SECRET_PATTERNS = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\b(?:xox[baprs])-[0-9A-Za-z-]{10,}\b/g,
  /\b[a-z]{2,4}-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{24,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

export function sanitizePath(input) {
  if (!input || typeof input !== 'string') return '';
  let out = input;
  // Windows user profiles
  out = out.replace(/[A-Za-z]:\\Users\\[^\\/"'\s]+/gi, '<HOME>');
  out = out.replace(/[A-Za-z]:\/Users\/[^\\/"'\s]+/gi, '<HOME>');
  // WSL UNC paths
  out = out.replace(/\\\\wsl(?:\.localhost|\$)\\[^\\]+\\home\\[^\\/"'\s]+/gi, '<WSL_HOME>');
  // POSIX home paths
  out = out.replace(/\/(?:Users|home)\/[^/"'\s]+/g, '<HOME>');
  return out;
}

export function looksLikeSecretValue(val, keyName = '') {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 8) return false;
  // Ignore obvious env variable placeholders like ${API_KEY} or $TOKEN or local file/directory paths
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(trimmed)) return false;
  if (/^(?:[A-Za-z]:[\\/]|\/|\.\.?[\\/]|\\\\)/.test(trimmed)) return false;
  if (/(?:DIR|DIRECTORY|PATH|HOME|ROOT)$/i.test(keyName)) return false;
  if (/^(?:your[_-]|replace[_-]|placeholder|example|dummy|none|true|false|\d+)$/i.test(trimmed)) return false;

  for (const re of GENERIC_SECRET_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(trimmed)) return true;
  }
  if (SECRET_KEY_RE.test(keyName) && trimmed.length >= 12 && !/\s/.test(trimmed)) {
    return true;
  }
  return false;
}

export function redactSecrets(text) {
  if (!text || typeof text !== 'string') return '';
  let out = sanitizePath(text);
  for (const re of GENERIC_SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, '<REDACTED_SECRET>');
  }
  // Redact email addresses
  out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '<REDACTED_EMAIL>');
  return out;
}

export function assertZeroPii(text) {
  if (typeof text !== 'string') return true;
  if (/[A-Za-z]:[\\/]Users[\\/][^\\/"'\s]+/i.test(text)) return false;
  if (/\/(?:Users|home)\/[A-Za-z0-9._-]+/i.test(text)) return false;
  if (/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.test(text)) return false;
  return true;
}
