/**
 * Read-only multi-client MCP configuration discovery across Windows, macOS, and Linux.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sanitizePath } from './sanitize.mjs';

function readJsonSafe(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Lightweight TOML parser specifically for Codex `[mcp_servers.<name>]` sections.
 */
export function parseCodexTomlMcpServers(rawToml) {
  const servers = {};
  if (typeof rawToml !== 'string') return servers;
  const lines = rawToml.split(/\r?\n/);
  let currentName = null;
  let inEnv = false;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;

    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      const sec = sectionMatch[1].trim();
      const envMatch = sec.match(/^mcp_servers\.([A-Za-z0-9_.-]+)\.env$/);
      const srvMatch = sec.match(/^mcp_servers\.([A-Za-z0-9_.-]+)$/);
      if (envMatch) {
        currentName = envMatch[1];
        inEnv = true;
        if (!servers[currentName]) servers[currentName] = { env: {} };
        if (!servers[currentName].env) servers[currentName].env = {};
      } else if (srvMatch) {
        currentName = srvMatch[1];
        inEnv = false;
        if (!servers[currentName]) servers[currentName] = { env: {} };
      } else {
        currentName = null;
        inEnv = false;
      }
      continue;
    }

    if (!currentName) continue;
    const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const key = kv[1].trim();
    const valRaw = kv[2].trim();

    if (inEnv) {
      const strVal = valRaw.replace(/^["']|["']$/g, '');
      servers[currentName].env[key] = strVal;
      continue;
    }

    if (key === 'command' || key === 'url') {
      servers[currentName][key] = valRaw.replace(/^["']|["']$/g, '');
    } else if (key === 'args' && valRaw.startsWith('[')) {
      try {
        const jsonLike = valRaw.replace(/'/g, '"');
        const parsed = JSON.parse(jsonLike);
        if (Array.isArray(parsed)) servers[currentName].args = parsed.map(String);
      } catch {
        servers[currentName].args = [];
      }
    }
  }
  return servers;
}

function normalizeServerEntry(client, configLabel, name, cfg) {
  if (!cfg || typeof cfg !== 'object') return null;
  const url = typeof cfg.url === 'string' ? cfg.url.trim()
    : (typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '');
  const command = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const rawEnv = cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env) ? cfg.env : {};
  const transport = url && !command ? 'http' : 'stdio';
  if (!command && !url) return null;

  return {
    client,
    configLabel: sanitizePath(configLabel),
    name: String(name),
    transport,
    command,
    args,
    url,
    envKeys: Object.keys(rawEnv),
    rawEnvForAudit: rawEnv,
  };
}

function extractServersFromJson(json) {
  if (!json || typeof json !== 'object') return {};
  if (json.mcpServers && typeof json.mcpServers === 'object') return json.mcpServers;
  if (json.servers && typeof json.servers === 'object') return json.servers;
  return {};
}

export function getDefaultConfigCandidates(opts = {}) {
  const home = opts.homeDir || os.homedir();
  const cwd = opts.cwd || process.cwd();
  const appData = opts.appData || process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const platform = opts.platform || process.platform;

  const list = [];
  if (platform === 'win32') {
    list.push({ client: 'Claude Desktop', file: path.join(appData, 'Claude', 'claude_desktop_config.json'), format: 'json' });
  } else if (platform === 'darwin') {
    list.push({ client: 'Claude Desktop', file: path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), format: 'json' });
  } else {
    list.push({ client: 'Claude Desktop', file: path.join(home, '.config', 'Claude', 'claude_desktop_config.json'), format: 'json' });
  }

  list.push(
    { client: 'Claude Code', file: path.join(home, '.claude.json'), format: 'json' },
    { client: 'Claude Code', file: path.join(home, '.claude', 'settings.json'), format: 'json' },
    { client: 'Claude Code (Project)', file: path.join(cwd, '.mcp.json'), format: 'json' },
    { client: 'Cursor', file: path.join(home, '.cursor', 'mcp.json'), format: 'json' },
    { client: 'Cursor (Project)', file: path.join(cwd, '.cursor', 'mcp.json'), format: 'json' },
    { client: 'Windsurf', file: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'), format: 'json' },
    { client: 'Antigravity', file: path.join(home, '.gemini', 'antigravity', 'mcp_config.json'), format: 'json' },
    { client: 'Gemini CLI', file: path.join(home, '.gemini', 'settings.json'), format: 'json' },
    { client: 'VS Code (Project)', file: path.join(cwd, '.vscode', 'mcp.json'), format: 'json' },
    { client: 'OpenAI Codex', file: path.join(home, '.codex', 'config.toml'), format: 'toml' },
  );
  return list;
}

export function discoverMcpConfigs(opts = {}) {
  const candidates = opts.configPath
    ? [{ client: 'Custom Config', file: path.resolve(opts.configPath), format: opts.configPath.endsWith('.toml') ? 'toml' : 'json' }]
    : getDefaultConfigCandidates(opts);

  const discoveredConfigs = [];
  const servers = [];
  const seen = new Set();

  for (const cand of candidates) {
    if (!fs.existsSync(cand.file)) continue;
    let map = {};
    if (cand.format === 'toml') {
      try {
        map = parseCodexTomlMcpServers(fs.readFileSync(cand.file, 'utf8'));
      } catch {
        continue;
      }
    } else {
      const parsed = readJsonSafe(cand.file);
      if (!parsed) continue;
      map = extractServersFromJson(parsed);
    }

    const entries = Object.entries(map);
    if (entries.length === 0) continue;

    discoveredConfigs.push({
      client: cand.client,
      configLabel: sanitizePath(cand.file),
      serverCount: entries.length,
    });

    for (const [name, cfg] of entries) {
      const normalized = normalizeServerEntry(cand.client, cand.file, name, cfg);
      if (!normalized) continue;
      const dedupKey = `${cand.client}::${name}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      servers.push(normalized);
    }
  }

  return { discoveredConfigs, servers };
}
