import http from 'node:http';
import readline from 'node:readline';
import { assessDdlAndFunctionRisks, auditRlsPerformanceAndIndexes } from './perfAndDdlAuditor.mjs';
import { auditRlsCoverage } from './rlsAuditor.mjs';

const OFFLINE_COMPANION_URL = 'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/';

export const MCP_TOOLS = [
  {
    name: 'rls-security-audit',
    description: 'Verify every PostgreSQL/Supabase CREATE TABLE enables ROW LEVEL SECURITY and flag permissive USING (true) or anon GRANT ALL policies (zero DB credentials).',
    inputSchema: {
      type: 'object',
      properties: {
        sqlMigration: { type: 'string' },
        ignoredPublicTables: { type: 'array', items: { type: 'string' } },
        includeLocalCliHint: { type: 'boolean' },
      },
      required: ['sqlMigration'],
    },
  },
  {
    name: 'performance-index-audit',
    description: 'Lint Supabase RLS policies for bare auth.uid() calls missing (SELECT auth.uid()) initPlan caching and unindexed RLS owner columns.',
    inputSchema: {
      type: 'object',
      properties: {
        sqlMigration: { type: 'string' },
        includeLocalCliHint: { type: 'boolean' },
      },
      required: ['sqlMigration'],
    },
  },
  {
    name: 'ddl-risk-assessment',
    description: 'Audit PostgreSQL migrations for SECURITY DEFINER functions lacking SET search_path, DROP/TRUNCATE statements, and lock-heavy NOT NULL rewrites.',
    inputSchema: {
      type: 'object',
      properties: {
        sqlMigration: { type: 'string' },
        includeLocalCliHint: { type: 'boolean' },
      },
      required: ['sqlMigration'],
    },
  },
];

export async function executeSqlAudit(payload = {}, { mode = 'batch_all', ppeBilling = null } = {}) {
  const sql = String(payload.sqlMigration || '');
  const includeHint = payload.includeLocalCliHint !== false;
  if (!sql.trim()) {
    return {
      mode,
      verdict: 'BLOCK',
      tablesChecked: 0,
      rlsMissingCount: 0,
      permissivePolicyCount: 0,
      perfWarningsCount: 0,
      ddlRiskCount: 0,
      findings: [{ severity: 'CRITICAL', rule: 'EMPTY_SQL', tableOrObject: 'migration', detail: 'Provide non-empty sqlMigration SQL text.', sqlFixHint: 'Paste DDL SQL statements.' }],
      ...(includeHint ? { offlineCompanion: OFFLINE_COMPANION_URL } : {}),
    };
  }

  let tablesChecked = 0;
  let rlsMissingCount = 0;
  let permissivePolicyCount = 0;
  let perfWarningsCount = 0;
  let ddlRiskCount = 0;
  const findings = [];

  try {
    if (mode === 'batch_all' || mode === 'rls-security-audit') {
      if (ppeBilling) {
        const ch = await ppeBilling.charge('rls-security-audit', 1);
        if (ch.eventChargeLimitReached) {
          return { mode, verdict: 'HALTED_BY_CHARGE_LIMIT', tablesChecked: 0, rlsMissingCount: 0, permissivePolicyCount: 0, perfWarningsCount: 0, ddlRiskCount: 0, findings: [] };
        }
      }
      const rls = auditRlsCoverage(sql, { ignoredPublicTables: payload.ignoredPublicTables });
      tablesChecked = rls.tablesChecked;
      rlsMissingCount = rls.rlsMissingCount;
      permissivePolicyCount = rls.permissivePolicyCount;
      findings.push(...rls.findings);
    }

    if (mode === 'batch_all' || mode === 'performance-index-audit') {
      let goPerf = true;
      if (ppeBilling) {
        const ch = await ppeBilling.charge('performance-index-audit', 1);
        if (ch.eventChargeLimitReached) goPerf = false;
      }
      if (goPerf) {
        const perf = auditRlsPerformanceAndIndexes(sql);
        perfWarningsCount = perf.perfWarningsCount;
        findings.push(...perf.findings);
      }
    }

    if (mode === 'batch_all' || mode === 'ddl-risk-assessment') {
      let goDdl = true;
      if (ppeBilling) {
        const ch = await ppeBilling.charge('ddl-risk-assessment', 1);
        if (ch.eventChargeLimitReached) goDdl = false;
      }
      if (goDdl) {
        const ddl = assessDdlAndFunctionRisks(sql);
        ddlRiskCount = ddl.ddlRiskCount;
        findings.push(...ddl.findings);
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      mode,
      verdict: 'BLOCK',
      tablesChecked: 0,
      rlsMissingCount: 0,
      permissivePolicyCount: 0,
      perfWarningsCount: 0,
      ddlRiskCount: 0,
      findings: [{ severity: 'CRITICAL', rule: 'REJECTED_DB_CREDENTIALS', tableOrObject: 'sqlMigration', detail: msg, sqlFixHint: 'Remove connection URI passwords before running lint.' }],
      ...(includeHint ? { offlineCompanion: OFFLINE_COMPANION_URL } : {}),
    };
  }

  const hasCriticalOrHigh = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const verdict = hasCriticalOrHigh ? 'BLOCK' : findings.length > 0 ? 'WARN' : 'PASS';

  return {
    mode,
    verdict,
    tablesChecked,
    rlsMissingCount,
    permissivePolicyCount,
    perfWarningsCount,
    ddlRiskCount,
    findings,
    ...(includeHint ? { offlineCompanion: OFFLINE_COMPANION_URL } : {}),
  };
}

export async function handleMcpJsonRpc(request, { ppeBilling = null } = {}) {
  if (!request || typeof request !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
  }
  const id = request.id ?? null;
  const method = request.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'supabase-postgres-rls-linter-mcp', version: '1.0.0' },
        capabilities: { tools: {} },
      },
    };
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };

  if (method === 'tools/call') {
    const toolName = request.params?.name;
    const args = request.params?.arguments || {};
    if (!['rls-security-audit', 'performance-index-audit', 'ddl-risk-assessment'].includes(toolName)) {
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${toolName}` } };
    }
    const res = await executeSqlAudit(args, { mode: toolName, ppeBilling });
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        isError: res.verdict === 'HALTED_BY_CHARGE_LIMIT',
      },
    };
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer({ ppeBilling = null } = {}) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpJsonRpc(req, { ppeBilling });
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
    }
  });
  return rl;
}

export function createMcpHttpServer({ ppeBilling = null } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, actor: 'supabase-postgres-rls-linter-mcp', mcpReady: true, tools: MCP_TOOLS.map((t) => t.name) }));
      return;
    }
    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rpcRes = await handleMcpJsonRpc(body, { ppeBilling });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(rpcRes ? JSON.stringify(rpcRes) : '');
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }));
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}
