import { stripSqlComments } from './rlsAuditor.mjs';

export function auditRlsPerformanceAndIndexes(sqlRaw) {
  const sql = stripSqlComments(sqlRaw);
  const findings = [];

  // 1. Detect auth.uid() / auth.jwt() calls in CREATE POLICY not wrapped in (SELECT auth.uid())
  const policyRe = /CREATE\s+POLICY\s+("?[^"\s]+"?)\s+ON\s+([a-zA-Z0-9_."]+)([\s\S]*?);/gi;
  const indexTexts = (sql.match(/CREATE\s+(?:UNIQUE\s+)?INDEX[\s\S]*?;/gi) || []).join('\n').toLowerCase();

  let pm;
  while ((pm = policyRe.exec(sql)) !== null) {
    const policyName = pm[1];
    const tableName = pm[2].replace(/"/g, '');
    const body = pm[3];

    if (/\bauth\.(?:uid|jwt)\s*\(\s*\)/i.test(body) && !/\(\s*select\s+auth\.(?:uid|jwt)\s*\(\s*\)\s*\)/i.test(body)) {
      findings.push({
        severity: 'WARN',
        rule: 'UNWRAPPED_AUTH_UID_INITPLAN',
        tableOrObject: `${tableName} (${policyName})`,
        detail: `Policy ${policyName} on ${tableName} calls auth.uid()/auth.jwt() per-row instead of cached initPlan.`,
        sqlFixHint: 'Wrap auth calls in subselect: (SELECT auth.uid()) = user_id',
      });
    }

    const colMatch = body.match(/(?:auth\.uid\(\)\)?\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\(?\s*(?:select\s+)?auth\.uid\(\))/i);
    if (colMatch) {
      const col = (colMatch[1] || colMatch[2]).toLowerCase();
      const shortTable = tableName.split('.').pop().toLowerCase();
      if (col !== 'id' && !indexTexts.includes(`(${col})`) && !indexTexts.includes(`${shortTable} (${col})`)) {
        findings.push({
          severity: 'WARN',
          rule: 'MISSING_RLS_COLUMN_INDEX',
          tableOrObject: `${tableName}.${col}`,
          detail: `Policy ${policyName} filters by "${col}" without a matching CREATE INDEX on ${tableName}(${col}).`,
          sqlFixHint: `CREATE INDEX IF NOT EXISTS idx_${shortTable}_${col} ON ${tableName} (${col});`,
        });
      }
    }
  }

  return { perfWarningsCount: findings.length, findings };
}

export function assessDdlAndFunctionRisks(sqlRaw) {
  const sql = stripSqlComments(sqlRaw);
  const findings = [];

  // 1. SECURITY DEFINER functions missing explicit SET search_path
  const fnRe = /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+)\s*\([^)]*\)([\s\S]*?)(?:\$\$[\s\S]*?\$\$|LANGUAGE\s+[a-zA-Z0-9_]+)[\s\S]{0,80}?;/gi;
  let fm;
  while ((fm = fnRe.exec(sql)) !== null) {
    const fnName = fm[1].replace(/"/g, '');
    const fnBlock = fm[0];
    if (/SECURITY\s+DEFINER/i.test(fnBlock) && !/SET\s+search_path\s*=/i.test(fnBlock)) {
      findings.push({
        severity: 'HIGH',
        rule: 'SECURITY_DEFINER_MISSING_SEARCH_PATH',
        tableOrObject: fnName,
        detail: `Function "${fnName}" uses SECURITY DEFINER without fixed SET search_path (vulnerable to schema shadowing).`,
        sqlFixHint: `ALTER FUNCTION ${fnName} SET search_path = public, pg_temp;`,
      });
    }
  }

  // 2. Destructive DROP / TRUNCATE statements
  const dropRe = /\b(DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?|DROP\s+COLUMN)\s+([a-zA-Z0-9_."]+)/gi;
  let dm;
  while ((dm = dropRe.exec(sql)) !== null) {
    findings.push({
      severity: 'HIGH',
      rule: 'DESTRUCTIVE_DDL_OPERATION',
      tableOrObject: dm[2].replace(/"/g, ''),
      detail: `Destructive statement "${dm[1].toUpperCase()} ${dm[2]}" risks irreversible data loss.`,
      sqlFixHint: 'Verify automated snapshot backup and two-phase deprecation before running DROP/TRUNCATE.',
    });
  }

  // 3. ALTER TABLE ... ADD COLUMN ... NOT NULL without DEFAULT (table-locking rewrite)
  const addColRe = /ALTER\s+TABLE\s+([a-zA-Z0-9_."]+)\s+ADD\s+(?:COLUMN\s+)?([a-zA-Z0-9_"]+)[^;]*\bNOT\s+NULL\b[^;]*/gi;
  let am;
  while ((am = addColRe.exec(sql)) !== null) {
    if (!/\bDEFAULT\b/i.test(am[0])) {
      findings.push({
        severity: 'WARN',
        rule: 'LOCK_HEAVY_NOT_NULL_ADD_COLUMN',
        tableOrObject: `${am[1].replace(/"/g, '')}.${am[2].replace(/"/g, '')}`,
        detail: `Adding NOT NULL column "${am[2]}" without DEFAULT fails on populated tables or forces heavy locks.`,
        sqlFixHint: 'Add nullable column first or specify constant DEFAULT before NOT NULL.',
      });
    }
  }

  return { ddlRiskCount: findings.length, findings };
}
