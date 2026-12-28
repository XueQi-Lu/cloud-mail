// Agent token storage. Plaintext is returned exactly once at creation;
// only its SHA-256 hash (bound to one user + one account) is stored.
// Raw D1 SQL on purpose: no ORM coupling, tables are agent-owned.

export const AGENT_TOKEN_TTL_DAYS = 90;
export const AGENT_TOKEN_EXPIRING_DAYS = 7;
export const AGENT_SCOPES = ['read', 'send'];

export const AGENT_TABLES_SQL = [
	`CREATE TABLE IF NOT EXISTS agent_token (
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
	)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_token_prefix ON agent_token (token_prefix)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_token_account ON agent_token (account_id)`,
	`CREATE TABLE IF NOT EXISTS agent_audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_id INTEGER,
		action TEXT NOT NULL,
		email_id INTEGER,
		result TEXT NOT NULL,
		ip TEXT,
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_audit_token_time ON agent_audit (token_id, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_agent_audit_time ON agent_audit (created_at)`,
];

const ensuredDbs = new WeakSet();
const ensuringDbs = new WeakMap();

export async function ensureTables(c) {
	const db = c?.env?.db;
	if (!db) throw new Error('D1 database not bound');
	if (ensuredDbs.has(db)) return;
	if (ensuringDbs.has(db)) return ensuringDbs.get(db);
	const job = (async () => {
		if (typeof db.batch === 'function') {
			await db.batch(AGENT_TABLES_SQL.map((sql) => db.prepare(sql)));
		} else {
			for (const sql of AGENT_TABLES_SQL) await db.prepare(sql).run();
		}
		ensuredDbs.add(db);
	})();
	ensuringDbs.set(db, job);
	try {
		await job;
	} finally {
		ensuringDbs.delete(db);
	}
}

export function base64UrlEncode(bytes) {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateTokenPlaintext(randomBytes) {
	const bytes = randomBytes || crypto.getRandomValues(new Uint8Array(32));
	return 'cma_' + base64UrlEncode(bytes);
}

export async function sha256Hex(text) {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function constantTimeEqual(a, b) {
	const sa = String(a || '');
	const sb = String(b || '');
	let diff = sa.length ^ sb.length;
	const len = Math.max(sa.length, sb.length);
	for (let i = 0; i < len; i++) {
		diff |= (sa.charCodeAt(i % (sa.length || 1)) || 0) ^ (sb.charCodeAt(i % (sb.length || 1)) || 0);
	}
	return diff === 0;
}

export function normalizeScopes(scopes) {
	if (scopes === undefined || scopes === null) return ['read'];
	const list = Array.isArray(scopes) ? scopes : String(scopes).split(',');
	const out = [];
	for (const s of list) {
		const v = String(s).trim().toLowerCase();
		if (!v) continue;
		if (!AGENT_SCOPES.includes(v)) {
			const err = new Error(`unknown scope: ${v}`);
			err.code = 400;
			throw err;
		}
		if (!out.includes(v)) out.push(v);
	}
	if (!out.length) {
		const err = new Error('scopes must not be empty');
		err.code = 400;
		throw err;
	}
	// send implies the ability to read what you sent / replies.
	if (out.includes('send') && !out.includes('read')) out.unshift('read');
	return out;
}

export function parseScopes(raw) {
	try {
		const parsed = JSON.parse(raw || '[]');
		return Array.isArray(parsed) ? parsed.filter((s) => AGENT_SCOPES.includes(s)) : [];
	} catch {
		return [];
	}
}

function publicTokenRow(row) {
	if (!row) return null;
	return {
		id: row.id,
		name: row.name,
		tokenPrefix: row.token_prefix,
		userId: row.user_id,
		accountId: row.account_id,
		accountEmail: row.account_email || null,
		scopes: parseScopes(row.scopes),
		expiresAt: row.expires_at,
		lastUsedAt: row.last_used_at,
		revokedAt: row.revoked_at,
		createdAt: row.created_at,
	};
}

export async function createToken(c, { name = '', userId, accountId, scopes, expiresInDays } = {}) {
	await ensureTables(c);
	const uid = Number(userId);
	const aid = Number(accountId);
	if (!Number.isInteger(uid) || uid <= 0 || !Number.isInteger(aid) || aid <= 0) {
		const err = new Error('userId and accountId are required');
		err.code = 400;
		throw err;
	}
	const account = await c.env.db
		.prepare('SELECT account_id, email FROM account WHERE account_id = ? AND user_id = ? AND is_del = 0')
		.bind(aid, uid)
		.first();
	if (!account) {
		const err = new Error('account does not belong to user');
		err.code = 400;
		throw err;
	}
	const days = expiresInDays === undefined ? AGENT_TOKEN_TTL_DAYS : Number(expiresInDays);
	if (!Number.isFinite(days) || days <= 0 || days > 365) {
		const err = new Error('expiresInDays must be between 1 and 365');
		err.code = 400;
		throw err;
	}
	const normalized = normalizeScopes(scopes);
	const plaintext = generateTokenPlaintext();
	const prefix = plaintext.slice(0, 8);
	const hash = await sha256Hex(plaintext);
	const expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
	const res = await c.env.db
		.prepare(
			`INSERT INTO agent_token (name, token_prefix, token_hash, user_id, account_id, scopes, expires_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
		)
		.bind(String(name || '').slice(0, 100), prefix, hash, uid, aid, JSON.stringify(normalized), expiresAt, new Date().toISOString())
		.run();
	const id = res?.meta?.last_row_id ?? res?.lastRowId ?? null;
	return {
		id,
		token: plaintext, // shown once, never stored
		tokenPrefix: prefix,
		name: String(name || ''),
		userId: uid,
		accountId: aid,
		accountEmail: account.email,
		scopes: normalized,
		expiresAt,
	};
}

export async function listTokens(c) {
	await ensureTables(c);
	const { results } = await c.env.db
		.prepare(
			`SELECT t.id, t.name, t.token_prefix, t.user_id, t.account_id, t.scopes,
			        t.expires_at, t.last_used_at, t.revoked_at, t.created_at, a.email AS account_email
			 FROM agent_token t LEFT JOIN account a ON a.account_id = t.account_id
			 ORDER BY t.id DESC`
		)
		.all();
	return (results || []).map(publicTokenRow);
}

export async function revokeToken(c, id) {
	await ensureTables(c);
	const res = await c.env.db
		.prepare('UPDATE agent_token SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
		.bind(new Date().toISOString(), Number(id))
		.run();
	return (res?.meta?.changes ?? 0) > 0;
}

// Returns the bound identity or null. Unknown / expired / revoked are
// indistinguishable to the caller (all become 401 upstream).
export async function verifyToken(c, plaintext, now = new Date()) {
	if (!plaintext || typeof plaintext !== 'string' || !plaintext.startsWith('cma_')) return null;
	await ensureTables(c);
	const prefix = plaintext.slice(0, 8);
	const hash = await sha256Hex(plaintext);
	const { results } = await c.env.db
		.prepare(
			`SELECT t.*, a.email AS account_email
			 FROM agent_token t LEFT JOIN account a ON a.account_id = t.account_id
			 WHERE t.token_prefix = ?`
		)
		.bind(prefix)
		.all();
	let matched = null;
	for (const row of results || []) {
		if (constantTimeEqual(row.token_hash, hash)) matched = row;
	}
	if (!matched) {
		// Dummy compare so unknown prefixes cost about the same.
		constantTimeEqual(hash, '0'.repeat(64));
		return null;
	}
	if (matched.revoked_at) return null;
	if (!matched.expires_at || new Date(matched.expires_at).getTime() <= now.getTime()) return null;
	if (!matched.account_email) return null; // bound account gone
	return {
		tokenId: matched.id,
		name: matched.name,
		userId: matched.user_id,
		accountId: matched.account_id,
		accountEmail: matched.account_email,
		scopes: parseScopes(matched.scopes),
		expiresAt: matched.expires_at,
		lastUsedAt: matched.last_used_at,
	};
}

export async function touchLastUsed(c, agent, now = new Date()) {
	if (!agent?.tokenId) return;
	const last = agent.lastUsedAt ? new Date(agent.lastUsedAt).getTime() : 0;
	if (now.getTime() - last < 60 * 60 * 1000) return;
	const job = c.env.db
		.prepare('UPDATE agent_token SET last_used_at = ? WHERE id = ?')
		.bind(now.toISOString(), agent.tokenId)
		.run()
		.catch(() => {});
	if (c.executionCtx?.waitUntil) c.executionCtx.waitUntil(job);
	else await job;
}

export function isExpiringSoon(agent, now = new Date()) {
	if (!agent?.expiresAt) return false;
	const remain = new Date(agent.expiresAt).getTime() - now.getTime();
	return remain > 0 && remain < AGENT_TOKEN_EXPIRING_DAYS * 24 * 60 * 60 * 1000;
}

export default { createToken, listTokens, revokeToken, verifyToken, ensureTables };
