# Supabase & PostgreSQL RLS Security & Migration Linter (`flyinghippo/supabase-postgres-rls-linter-mcp`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-xiaomo945-supabase-postgres-rls-linter-mcp-293f6e08/badge.svg)](https://www.tensorblock.co/mcp/servers/github-xiaomo945-supabase-postgres-rls-linter-mcp-293f6e08)

[![Glama MCP Server](https://glama.ai/mcp/servers/xiaomo945/supabase-postgres-rls-linter-mcp/badges/score.svg)](https://glama.ai/mcp/servers/xiaomo945/supabase-postgres-rls-linter-mcp)

> 🔍 **Glama MCP Listing & Inspector**: Browse tool schemas, inspect quality checks, or test live via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on [https://glama.ai/mcp/servers/xiaomo945/supabase-postgres-rls-linter-mcp](https://glama.ai/mcp/servers/xiaomo945/supabase-postgres-rls-linter-mcp).

Zero-Playwright **Apify Pay-Per-Event (PPE)** Actor & **Model Context Protocol (MCP)** server (`mcpReady: true`) for Cursor, Claude Code, Lovable, and Bolt builders. Audits raw `.sql` migration text with **zero database connections or credentials required**.

- **Free Browser Companion**: [VibeCheck RLS & CLAUDE.md Auditor](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/) · [Compliance & Security Hub](https://tryouraitools.com/kit/)
- **Offline Pro Kits (One-Time License)**: [**Buy `BP1` All-Access B2B Suite (`$149` Creem)**](https://www.creem.io/product/prod_4IW32tBICwiOF5P6j1QdEG) · [Claude Code & Multi-Agent Token Cost Guardrail Kit ($49 Gumroad)](https://9062378722276.gumroad.com/l/claude-code-token-cost-guardrail-kit) · [Enterprise Agentic Ops & MCP Security Kit ($99 Gumroad)](https://9062378722276.gumroad.com/l/enterprise-agentic-ops-mcp-security-kit)

## Quick Install in Claude Code / Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "supabase-postgres-rls-linter-mcp": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.apify.com/?actors=flyinghippo/supabase-postgres-rls-linter-mcp"]
    }
  }
}
```

Or run locally via stdio without cloud dependencies:

```bash
node src/main.mjs --mcp-stdio
```

## Pay-Per-Event Pricing & MCP Tools

| Tool / PPE Event | Price (USD) | Deterministic SQL Lint |
|---|---|---|
| `actor-start` | `$0.0005` | Actor startup / MCP initialization |
| `rls-security-audit` | `$0.006` | Flags tables missing `ENABLE ROW LEVEL SECURITY`, wide-open `USING (true)` policies, and `GRANT ALL ... TO anon/public` |
| `performance-index-audit` | `$0.004` | Flags bare `auth.uid()`/`auth.jwt()` missing `(SELECT auth.uid())` initPlan caching and unindexed RLS owner columns |
| `ddl-risk-assessment` | `$0.003` | Catches `SECURITY DEFINER` functions missing `SET search_path`, `DROP TABLE`/`TRUNCATE`, and table-locking `ADD COLUMN ... NOT NULL` |

## Zero-Upload IDE Extension & Local B2B Companion

- **Browser-Local VibeShip Guard ($49 Pro)**: https://tryouraitools.com/tools/vibecheck-rls-claude-audit/
- **Open VSX / VS Code Extension**: `flyinghippo/vibeship-guard-mcp`
- **All Offline Compliance & Dev Guardrail Suites**: https://tryouraitools.com/kit/

## Local Verification

```bash
npm test
```
