/**
 * Zero-DB-Credential SQL Migration & Supabase RLS Coverage Auditor.
 */

const DB_CREDS_RX = /postgres(?:ql)?:\/\/[^:\s"']+:[^@\s"']+@/i;

export function stripSqlComments(sqlText) {
  return String(sqlText || '')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ');
}

function normalizeTableName(raw) {
  return String(raw || '').replace(/"/g, '').trim();
}

export function auditRlsCoverage(sqlRaw, { ignoredPublicTables = [] } = {}) {
  if (DB_CREDS_RX.test(String(sqlRaw || ''))) {
    throw new Error('REJECTED_DB_CREDENTIALS: Connection strings with passwords are prohibited. Paste SQL DDL text only.');
  }

  const sql = stripSqlComments(sqlRaw);
  const ignoredSet = new Set(
    (Array.isArray(ignoredPublicTables) ? ignoredPublicTables : []).map((t) => normalizeTableName(t).toLowerCase()),
  );

  const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/gi;
  const tables = [];
  let m;
  while ((m = createRe.exec(sql)) !== null) {
    const tbl = normalizeTableName(m[1]);
    if (!tables.includes(tbl)) tables.push(tbl);
  }

  const findings = [];
  let rlsMissingCount = 0;
  let permissivePolicyCount = 0;

  for (const tbl of tables) {
    const shortName = tbl.split('.').pop();
    if (ignoredSet.has(tbl.toLowerCase()) || ignoredSet.has(shortName.toLowerCase())) {
      continue;
    }

    const esc = tbl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const shortEsc = shortName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    const rlsRe = new RegExp(`ALTER\\s+TABLE\\s+(?:ONLY\\s+)?(?:"?${esc}"?|"?[a-zA-Z0-9_]+\\.${shortEsc}"?|"?${shortEsc}"?)\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`, 'i');
    if (!rlsRe.test(sql)) {
      rlsMissingCount += 1;
      findings.push({
        severity: 'CRITICAL',
        rule: 'MISSING_ENABLE_RLS',
        tableOrObject: tbl,
        detail: `Table "${tbl}" does not execute ALTER TABLE ... ENABLE ROW LEVEL SECURITY; PostgREST exposes all rows publicly.`,
        sqlFixHint: `ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`,
      });
    }

    const wildcardRe = new RegExp(`CREATE\\s+POLICY[\\s\\S]{0,280}?ON\\s+(?:"?${esc}"?|"?[a-zA-Z0-9_]+\\.${shortEsc}"?|"?${shortEsc}"?)[\\s\\S]{0,280}?(?:USING|WITH\\s+CHECK)\\s*\\(\\s*true\\s*\\)`, 'gi');
    if (wildcardRe.test(sql)) {
      permissivePolicyCount += 1;
      findings.push({
        severity: 'CRITICAL',
        rule: 'PERMISSIVE_USING_TRUE_POLICY',
        tableOrObject: tbl,
        detail: `Table "${tbl}" defines a wide-open USING (true) / WITH CHECK (true) RLS policy bypassing tenant isolation.`,
        sqlFixHint: `Replace USING (true) with USING ((SELECT auth.uid()) = user_id) FOR ALL TO authenticated.`,
      });
    }

    const anonGrantRe = new RegExp(`GRANT\\s+ALL\\s+ON\\s+(?:TABLE\\s+)?(?:"?${esc}"?|"?[a-zA-Z0-9_]+\\.${shortEsc}"?|"?${shortEsc}"?)\\s+TO\\s+(?:anon|public)\\b`, 'i');
    if (anonGrantRe.test(sql)) {
      permissivePolicyCount += 1;
      findings.push({
        severity: 'HIGH',
        rule: 'OVERBROAD_ANON_GRANT',
        tableOrObject: tbl,
        detail: `Table "${tbl}" grants ALL privileges directly to anon/public role.`,
        sqlFixHint: `REVOKE ALL ON TABLE ${tbl} FROM anon, public;`,
      });
    }
  }

  return {
    tablesChecked: tables.length,
    rlsMissingCount,
    permissivePolicyCount,
    findings,
  };
}
