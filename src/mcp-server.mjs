/**
 * Zero-dependency stdio MCP server for mcp-bloat (`npx mcp-bloat mcp`).
 */
import { discoverMcpConfigs } from './discover.mjs';
import { analyzeToolsList, auditServers, calculateSessionCost } from './probe.mjs';

const SERVER_INFO = { name: 'mcp-bloat', version: '1.1.0' };

const TOOLS = [
  {
    name: 'audit_mcp_bloat',
    description: 'Audit local MCP client configs for tool-schema token bloat, 20-turn USD overhead, and static security issues (Zero-PII).',
    inputSchema: {
      type: 'object',
      properties: {
        staticOnly: { type: 'boolean', description: 'If true, runs static config security audit without spawning stdio MCP servers (default true).' },
        configPath: { type: 'string', description: 'Optional path to a specific mcp.json or config.toml file.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'estimate_tool_schema_tokens',
    description: 'Calculate exact token overhead, bloat grade, MCP03 poisoning/rug-pull hash drift, risky capabilities, and 20-turn USD cost for a tools/list JSON array.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: { type: 'array', description: 'Array of MCP tool definition objects ({ name, description, inputSchema }).' },
        baselineHashes: { type: 'object', description: 'Optional map of toolName -> sha256 baseline hash to detect MCP03 Rug Pull drift.' },
      },
      required: ['tools'],
      additionalProperties: false,
    },
  },
];

function writeMsg(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

export async function handleJsonRpc(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    if (name === 'audit_mcp_bloat') {
      const { discoveredConfigs, servers } = discoverMcpConfigs({ configPath: args.configPath });
      const report = await auditServers(servers, { staticOnly: args.staticOnly !== false, timeoutMs: 6000 });
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ discoveredConfigs, ...report }, null, 2) }],
        },
      };
    }
    if (name === 'estimate_tool_schema_tokens') {
      const analysis = analyzeToolsList(Array.isArray(args.tools) ? args.tools : []);
      const sessionCost20Turns = calculateSessionCost(analysis.totalTokens, 20);
      let pinDrift = null;
      if (args.baselineHashes && typeof args.baselineHashes === 'object') {
        pinDrift = analysis.tools
          .filter((t) => args.baselineHashes[t.name] && args.baselineHashes[t.name] !== t.pinHash)
          .map((t) => ({
            name: t.name,
            expectedHash: String(args.baselineHashes[t.name]).slice(0, 12),
            currentHash: t.pinHash.slice(0, 12),
          }));
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ ...analysis, sessionCost20Turns, ...(pinDrift ? { pinDrift } : {}) }, null, 2) }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
  }
  if (id !== undefined) {
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  }
  return null;
}

export function startMcpServer() {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async (chunk) => {
    buf += chunk;
    const lines = buf.split(/\r?\n/);
    buf = lines.pop() ?? '';
    for (const line of lines) {
      const t = line.trim();
      if (!t) continue;
      try {
        const msg = JSON.parse(t);
        const res = await handleJsonRpc(msg);
        if (res) writeMsg(res);
      } catch (err) {
        writeMsg({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err?.message || err) } });
      }
    }
  });
}
