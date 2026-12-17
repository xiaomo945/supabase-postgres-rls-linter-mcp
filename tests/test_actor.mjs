import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { runSupabaseRlsActor } from '../src/main.mjs';
import { handleMcpJsonRpc } from '../src/mcpServer.mjs';
import { createPpeBilling } from '../src/ppeBilling.mjs';

const MISSING_RLS_SQL = `
CREATE TABLE public.orders (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);
CREATE TABLE public.public_countries (code text PRIMARY KEY);
`;

const UNSAFE_POLICY_AND_DDL_SQL = `
CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY "allow_all_temp" ON public.invoices FOR ALL USING (true);
CREATE POLICY "perf_warn" ON public.invoices FOR SELECT USING (auth.uid() = user_id);
CREATE OR REPLACE FUNCTION public.admin_stats() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
`;

const HARDENED_SQL = `
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE INDEX idx_invoices_user_id ON public.invoices (user_id);
CREATE POLICY "owner_only" ON public.invoices
  FOR ALL TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK ((SELECT auth.uid()) = user_id);
CREATE OR REPLACE FUNCTION public.safe_count() RETURNS int
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1; $$;
`;

test('catches missing ENABLE RLS while honoring ignoredPublicTables and blocks USING (true) + unindexed auth.uid()', async () => {
  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-rls-'));
  try {
    const missOut = await runSupabaseRlsActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', sqlMigration: MISSING_RLS_SQL, ignoredPublicTables: ['public_countries'] },
    });
    assert.equal(missOut.results[0].verdict, 'BLOCK');
    assert.equal(missOut.results[0].tablesChecked, 2);
    assert.equal(missOut.results[0].rlsMissingCount, 1);

    const openOut = await runSupabaseRlsActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', sqlMigration: UNSAFE_POLICY_AND_DDL_SQL },
    });
    const r = openOut.results[0];
    assert.equal(r.verdict, 'BLOCK');
    assert.equal(r.permissivePolicyCount, 1);
    assert.equal(r.perfWarningsCount, 2);
    assert.equal(r.ddlRiskCount, 1);
    const rules = r.findings.map((f) => f.rule);
    assert.ok(rules.includes('PERMISSIVE_USING_TRUE_POLICY'));
    assert.ok(rules.includes('UNWRAPPED_AUTH_UID_INITPLAN'));
    assert.ok(rules.includes('MISSING_RLS_COLUMN_INDEX'));
    assert.ok(rules.includes('SECURITY_DEFINER_MISSING_SEARCH_PATH'));

    const passOut = await runSupabaseRlsActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', sqlMigration: HARDENED_SQL },
    });
    assert.equal(passOut.results[0].verdict, 'PASS');
    assert.equal(passOut.results[0].findings.length, 0);
    assert.equal(passOut.results[0].offlineCompanion, 'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/');
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('PPE Actor.charge() & eventChargeLimitReached halts batch & rejects DB password URIs', async () => {
  const events = [];
  const mockSdk = {
    async init() {},
    async pushData() {},
    async setValue() {},
    async exit() {},
    async charge({ eventName, count }) {
      events.push(eventName);
      if (eventName === 'performance-index-audit') {
        return { eventChargeLimitReached: true, chargedCount: 1 };
      }
      return { eventChargeLimitReached: false, chargedCount: count };
    },
  };

  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-rls-ppe-'));
  try {
    const out = await runSupabaseRlsActor({
      storageDir: tmpStorage,
      actorSdk: mockSdk,
      input: { mode: 'batch_all', sqlMigration: HARDENED_SQL },
    });
    assert.deepEqual(events, ['actor-start', 'rls-security-audit', 'performance-index-audit']);
    assert.equal(out.ppeSummary.haltedByChargeLimit, true);
    assert.equal(out.ppeSummary.totalEstimatedUsd, 0.0105);

    const credReject = await runSupabaseRlsActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', sqlMigration: 'postgresql://postgres:secretpw@db.acme.supabase.co:5432/postgres' },
    });
    assert.equal(credReject.results[0].verdict, 'BLOCK');
    assert.equal(credReject.results[0].findings[0].rule, 'REJECTED_DB_CREDENTIALS');
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC exposes and bills Actor #7 SQL linter tools', async () => {
  const billed = [];
  const billing = createPpeBilling({
    actorSdk: {
      async charge({ eventName, count }) {
        billed.push(eventName);
        return { eventChargeLimitReached: false, chargedCount: count };
      },
    },
  });

  const listRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { ppeBilling: billing });
  assert.deepEqual(listRes.result.tools.map((t) => t.name), [
    'rls-security-audit',
    'performance-index-audit',
    'ddl-risk-assessment',
  ]);

  const callRes = await handleMcpJsonRpc({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'rls-security-audit', arguments: { sqlMigration: MISSING_RLS_SQL } },
  }, { ppeBilling: billing });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.verdict, 'BLOCK');
  assert.equal(parsed.rlsMissingCount, 2);
  assert.deepEqual(billed, ['rls-security-audit']);
});
