-- Agent API tables (first batch). Kept in sync with
-- src/agent/token-service.js AGENT_TABLES_SQL / ensureTables().
-- Optional pre-creation:  wrangler d1 execute <db> --file migrations/0001_agent.sql
-- The worker also creates these idempotently on first agent request.

CREATE TABLE IF NOT EXISTS agent_token (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL DEFAULT '',
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL,
	user_id INTEGER NOT NULL,
	account_id INTEGER NOT NULL,
	scopes TEXT NOT NULL DEFAULT '["read"]',
	expires_at TEXT NOT NULL,
	last_used_at TEXT,
	revoked_at TEXT,
	created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_token_prefix ON agent_token (token_prefix);
CREATE INDEX IF NOT EXISTS idx_agent_token_account ON agent_token (account_id);

CREATE TABLE IF NOT EXISTS agent_audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	token_id INTEGER,
	action TEXT NOT NULL,
	email_id INTEGER,
	result TEXT NOT NULL,
	ip TEXT,
	created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_audit_token_time ON agent_audit (token_id, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_audit_time ON agent_audit (created_at);
