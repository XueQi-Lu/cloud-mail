// Agent isolation tests. Zero dependencies beyond Node itself:
//   node --test test/agent-isolation.test.js
// D1 is faked with node:sqlite (real SQL), KV with a Map, and upstream
// emailService / r2Service / jwtUtils with recording mocks. The handler
// factory under test is the production one from src/agent/email-api.js.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import { extractCodeAndLink } from '../src/agent/code-extract.js';
import { createToken, listTokens, sha256Hex, constantTimeEqual } from '../src/agent/token-service.js';
import { parseAllowlist, isRecipientAllowed } from '../src/agent/rate-limit.js';
import { createAgentHandlers } from '../src/agent/email-api.js';

// ---------- fakes ----------
function fakeD1() {
	const sqlite = new DatabaseSync(':memory:');
	const db = {
		_sqlite: sqlite,
		prepare(sql) {
			const stmt = {
				_sql: sql,
				_binds: [],
				bind(...args) { this._binds = args; return this; },
				async run() {
					const info = sqlite.prepare(sql).run(...this._binds);
					return { meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
				},
				async all() {
					return { results: sqlite.prepare(sql).all(...this._binds) };
				},
				async first() {
					return sqlite.prepare(sql).get(...this._binds) ?? null;
				},
			};
			return stmt;
		},
		async batch(stmts) {
			const out = [];
			for (const s of stmts) out.push(await s.run());
			return out;
		},
	};
	return db;
}

function fakeKv() {
	const map = new Map();
	return {
		_map: map,
		async get(key, opts) {
			const v = map.get(key);
			if (v === undefined) return null;
			return opts?.type === 'json' ? JSON.parse(v) : v;
		},
		async put(key, value) { map.set(key, String(value)); },
	};
}

const sentCalls = [];
const deps = {
	emailService: {
		async send(c, params, userId) {
			sentCalls.push({ params, userId });
			return [{ emailId: 9000 + sentCalls.length }];
		},
	},
	r2Service: {
		async getObj(c, key) {
			if (key === 'attachments/aaa.txt') return new TextEncoder().encode('hello attachment');
			if (key === 'attachments/evil.html') return { body: new Response('<script>1</script>').body };
			return null;
		},
	},
	jwtUtils: {
		async verifyToken(c, token) {
			if (token === 'admin-jwt') return { userId: 99, token: 'tok-admin', gen: 1 };
			if (token === 'user-jwt') return { userId: 1, token: 'tok-user', gen: 1 };
			return null;
		},
	},
	constant: { AUTH_GEN: 1 },
	KvConst: { AUTH_INFO: 'auth-uid:' },
};
const handlers = createAgentHandlers(deps);

let env;
function ctx({ token, jwt, query = {}, params = {}, body } = {}) {
	const headers = {};
	const reqHeaders = {};
	if (token) reqHeaders['authorization'] = `Bearer ${token}`;
	if (jwt) reqHeaders['authorization'] = jwt;
	reqHeaders['cf-connecting-ip'] = '203.0.113.7';
	return {
		env,
		req: {
			header: (name) => reqHeaders[name.toLowerCase()],
			query: (name) => (name === undefined ? query : query[name]),
			param: (name) => params[name],
			json: async () => {
				if (body === undefined) throw new Error('no body');
				return body;
			},
		},
		header(name, value) { headers[name.toLowerCase()] = value; },
		set() {},
		json(obj, status = 200) {
			return new Response(JSON.stringify(obj), {
				status,
				headers: { 'content-type': 'application/json', ...headers },
			});
		},
	};
}
async function bodyOf(res) {
	return JSON.parse(await res.text());
}

let tokenA; // read+send, account 1 / user 1
let tokenAReadOnly;
let tokenB; // read+send, account 2 / user 2

before(async () => {
	env = { db: fakeD1(), kv: fakeKv(), admin: 'admin@example.com' };
	const sql = env.db._sqlite;
	sql.exec(`
		CREATE TABLE account (account_id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT DEFAULT '',
			user_id INTEGER NOT NULL, is_del INTEGER DEFAULT 0);
		CREATE TABLE email (email_id INTEGER PRIMARY KEY, send_email TEXT, name TEXT, account_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL, subject TEXT, code TEXT DEFAULT '', text TEXT, content TEXT,
			cc TEXT DEFAULT '[]', recipient TEXT, to_email TEXT DEFAULT '', in_reply_to TEXT DEFAULT '',
			message_id TEXT DEFAULT '', type INTEGER DEFAULT 0, unread INTEGER DEFAULT 0,
			create_time TEXT DEFAULT CURRENT_TIMESTAMP, is_del INTEGER DEFAULT 0);
		CREATE TABLE attachments (att_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, email_id INTEGER NOT NULL,
			account_id INTEGER NOT NULL, key TEXT NOT NULL, filename TEXT, mime_type TEXT, size INTEGER,
			type INTEGER DEFAULT 0, content_id TEXT, create_time TEXT DEFAULT CURRENT_TIMESTAMP);
		INSERT INTO account VALUES (1, 'coco@example.com', 'Coco', 1, 0);
		INSERT INTO account VALUES (2, 'xiyang@example.com', 'Xiyang', 2, 0);
		INSERT INTO email (email_id, send_email, account_id, user_id, subject, text, content, recipient, to_email, message_id, type, create_time)
			VALUES (101, 'noreply@service.example', 1, 1, 'Your verification code',
				'Your verification code is 482916. It expires in 10 minutes.',
				'<p>Your verification code is <b>482916</b></p><a href="https://service.example/verify?token=abc123">Verify</a>',
				'[{"address":"coco@example.com"}]', 'coco@example.com', '<msg-101@service.example>', 0, '2026-12-28 10:00:00');
		INSERT INTO email (email_id, send_email, account_id, user_id, subject, text, recipient, to_email, type, create_time)
			VALUES (102, 'friend@example.com', 1, 1, 'Lunch tomorrow?', 'See you at noon in 2026.',
				'[{"address":"coco@example.com"}]', 'coco@example.com', 0, '2026-12-28 11:00:00');
		INSERT INTO email (email_id, send_email, account_id, user_id, subject, text, recipient, to_email, message_id, type, create_time)
			VALUES (201, 'secret@service.example', 2, 2, 'B private mail', 'B secret body 777777',
				'[{"address":"xiyang@example.com"}]', 'xiyang@example.com', '<msg-201@service.example>', 0, '2026-12-28 10:30:00');
		INSERT INTO attachments VALUES (11, 1, 101, 1, 'attachments/aaa.txt', 'note.txt', 'text/plain', 16, 0, NULL, '2026-12-28 10:00:00');
		INSERT INTO attachments VALUES (12, 1, 101, 1, 'attachments/evil.html', 'evil.html', 'text/html', 18, 0, NULL, '2026-12-28 10:00:00');
		INSERT INTO attachments VALUES (21, 2, 201, 2, 'attachments/bbb.txt', 'b.txt', 'text/plain', 3, 0, NULL, '2026-12-28 10:30:00');
	`);
	await env.kv.put('auth-uid:99', JSON.stringify({ tokens: ['tok-admin'], user: { userId: 99, email: 'admin@example.com' } }));
	await env.kv.put('auth-uid:1', JSON.stringify({ tokens: ['tok-user'], user: { userId: 1, email: 'coco@example.com' } }));

	const boot = ctx({});
	tokenA = (await createToken(boot, { name: 'a-agent', userId: 1, accountId: 1, scopes: ['read', 'send'] })).token;
	tokenAReadOnly = (await createToken(boot, { name: 'a-read', userId: 1, accountId: 1, scopes: ['read'] })).token;
	tokenB = (await createToken(boot, { name: 'b-agent', userId: 2, accountId: 2, scopes: ['read', 'send'] })).token;
});

// ---------- pure functions ----------
test('code-extract: chinese, english, link, false positives', () => {
	assert.equal(extractCodeAndLink({ text: '您的验证码是 639204，请勿泄露。' }).code, '639204');
	assert.equal(extractCodeAndLink({ text: '123456 is your verification code' }).code, '123456');
	assert.equal(extractCodeAndLink({ subject: 'OTP', text: 'code: 7788' }).code, '7788');
	assert.equal(
		extractCodeAndLink({ html: '<a href="https://x.example/reset?token=t1">Reset</a>' }).link,
		'https://x.example/reset?token=t1'
	);
	assert.equal(extractCodeAndLink({ text: 'Meeting in 2026, budget ¥123456, order no: 998877' }).code, '');
	assert.equal(extractCodeAndLink({ text: 'Call 13800138000 for help' }).code, '');
	assert.equal(extractCodeAndLink({ text: 'no codes here' }).code, '');
});

test('token hashing + constant-time compare + allowlist matching', async () => {
	assert.equal(await sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	assert.ok(constantTimeEqual('abcd', 'abcd'));
	assert.ok(!constantTimeEqual('abcd', 'abce'));
	assert.ok(!constantTimeEqual('abcd', 'abcde'));
	const list = parseAllowlist({ AGENT_SEND_ALLOWLIST: 'Example.com, vip@other.example' });
	assert.ok(isRecipientAllowed('a@example.com', list));
	assert.ok(isRecipientAllowed('vip@other.example', list));
	assert.ok(!isRecipientAllowed('a@other.example', list));
	assert.ok(isRecipientAllowed('anyone@anywhere.example', [])); // default off
});

// ---------- token storage ----------
test('token plaintext is never stored or listed', async () => {
	const rows = env.db._sqlite.prepare('SELECT * FROM agent_token').all();
	for (const row of rows) {
		assert.ok(!JSON.stringify(row).includes(tokenA));
		assert.match(row.token_hash, /^[0-9a-f]{64}$/);
		assert.equal(row.token_prefix.length, 8);
	}
	const listed = await listTokens(ctx({}));
	assert.ok(listed.length >= 3);
	assert.ok(!JSON.stringify(listed).includes('token_hash'));
	assert.ok(!JSON.stringify(listed).includes(tokenA));
});

// ---------- isolation: read side ----------
test('list/search only see own account', async () => {
	const list = await bodyOf(await handlers.list(ctx({ token: tokenA })));
	assert.deepEqual(list.data.list.map((e) => e.emailId), [102, 101]);
	const search = await bodyOf(await handlers.search(ctx({ token: tokenA, query: { text: 'private' } })));
	assert.deepEqual(search.data.list, []);
	const searchOwn = await bodyOf(await handlers.search(ctx({ token: tokenA, query: { text: 'verification' } })));
	assert.deepEqual(searchOwn.data.list.map((e) => e.emailId), [101]);
});

test('cross-account read is 404, own read extracts code+link at read time', async () => {
	const cross = await handlers.read(ctx({ token: tokenA, params: { id: '201' } }));
	assert.equal(cross.status, 404);
	const own = await handlers.read(ctx({ token: tokenA, params: { id: '101' } }));
	assert.equal(own.status, 200);
	const data = (await bodyOf(own)).data;
	assert.equal(data.extracted_code, '482916');
	assert.equal(data.extracted_link, 'https://service.example/verify?token=abc123');
	// Extraction must not be persisted.
	const row = env.db._sqlite.prepare('SELECT code FROM email WHERE email_id = 101').get();
	assert.equal(row.code, '');
});

test('attachments: cross-account 404, list hides key, download streams with safe headers', async () => {
	assert.equal((await handlers.listAttachments(ctx({ token: tokenA, params: { id: '201' } }))).status, 404);
	assert.equal(
		(await handlers.downloadAttachment(ctx({ token: tokenA, params: { id: '201', attId: '21' } }))).status,
		404
	);
	assert.equal(
		(await handlers.downloadAttachment(ctx({ token: tokenA, params: { id: '101', attId: '21' } }))).status,
		404
	);
	const list = await bodyOf(await handlers.listAttachments(ctx({ token: tokenA, params: { id: '101' } })));
	assert.equal(list.data.list.length, 2);
	assert.ok(!JSON.stringify(list).includes('attachments/'));

	const dl = await handlers.downloadAttachment(ctx({ token: tokenA, params: { id: '101', attId: '11' } }));
	assert.equal(dl.status, 200);
	assert.equal(await dl.text(), 'hello attachment');
	assert.match(dl.headers.get('content-disposition'), /attachment/);

	const evil = await handlers.downloadAttachment(ctx({ token: tokenA, params: { id: '101', attId: '12' } }));
	assert.equal(evil.headers.get('content-type'), 'application/octet-stream');
	assert.equal(evil.headers.get('x-content-type-options'), 'nosniff');
});

test('mark read: cross-account 404, own ok', async () => {
	assert.equal((await handlers.markRead(ctx({ token: tokenA, params: { id: '201' } }))).status, 404);
	assert.equal((await handlers.markRead(ctx({ token: tokenA, params: { id: '102' } }))).status, 200);
});

// ---------- auth failures ----------
test('expired / revoked / garbage tokens are indistinguishable 401', async () => {
	const boot = ctx({});
	const short = await createToken(boot, { name: 'short', userId: 1, accountId: 1, scopes: ['read'], expiresInDays: 1 });
	env.db._sqlite.prepare("UPDATE agent_token SET expires_at = '2020-01-01T00:00:00.000Z' WHERE id = ?").run(short.id);
	assert.equal((await handlers.list(ctx({ token: short.token }))).status, 401);

	const toRevoke = await createToken(boot, { name: 'rev', userId: 1, accountId: 1, scopes: ['read'] });
	env.db._sqlite.prepare('UPDATE agent_token SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), toRevoke.id);
	assert.equal((await handlers.list(ctx({ token: toRevoke.token }))).status, 401);

	assert.equal((await handlers.list(ctx({ token: 'cma_notarealtokenvalue' }))).status, 401);
	assert.equal((await handlers.list(ctx({}))).status, 401);
	assert.equal((await handlers.list(ctx({ jwt: 'admin-jwt' }))).status, 401); // JWT is not an agent token
});

test('expiring-soon token gets warning headers', async () => {
	const soon = await createToken(ctx({}), { name: 'soon', userId: 1, accountId: 1, scopes: ['read'], expiresInDays: 3 });
	const res = await handlers.list(ctx({ token: soon.token }));
	assert.equal(res.status, 200);
	assert.equal(res.headers.get('x-agent-token-expiring'), '1');
	assert.ok(res.headers.get('x-agent-token-expires-at'));
	const normal = await handlers.list(ctx({ token: tokenA }));
	assert.equal(normal.headers.get('x-agent-token-expiring'), null);
});

// ---------- send side ----------
test('no send scope 403; forged From 403; foreign accountId 403', async () => {
	const body = { to: ['x@example.com'], subject: 'hi', text: 'hello' };
	assert.equal((await handlers.send(ctx({ token: tokenAReadOnly, body }))).status, 403);
	assert.equal(
		(await handlers.send(ctx({ token: tokenA, body: { ...body, from: 'xiyang@example.com' } }))).status,
		403
	);
	assert.equal(
		(await handlers.send(ctx({ token: tokenA, body: { ...body, accountId: 2 } }))).status,
		403
	);
	assert.equal(
		(await handlers.list(ctx({ token: tokenA, query: { accountId: '2' } }))).status,
		403
	);
});

test('send pins account, allowlist default off then enforced, daily limit 429 + audit denied', async () => {
	sentCalls.length = 0;
	const ok = await handlers.send(ctx({
		token: tokenA,
		body: { to: ['friend@outside.example'], subject: 'hi', text: 'hello' },
	}));
	assert.equal(ok.status, 200);
	assert.equal(sentCalls[0].params.accountId, 1);
	assert.equal(sentCalls[0].userId, 1);

	env.AGENT_SEND_ALLOWLIST = 'example.com';
	const blocked = await handlers.send(ctx({
		token: tokenA,
		body: { to: ['friend@outside.example'], subject: 'hi', text: 'hello' },
	}));
	assert.equal(blocked.status, 403);
	delete env.AGENT_SEND_ALLOWLIST;

	// One send already succeeded today for tokenA; cap at 1.
	env.AGENT_SEND_DAILY_LIMIT = '1';
	const limited = await handlers.send(ctx({
		token: tokenA,
		body: { to: ['friend@example.com'], subject: 'hi', text: 'hello' },
	}));
	assert.equal(limited.status, 429);
	delete env.AGENT_SEND_DAILY_LIMIT;
	const denied = env.db._sqlite
		.prepare("SELECT COUNT(*) AS n FROM agent_audit WHERE action = 'send' AND result = 'denied'")
		.get();
	assert.ok(denied.n >= 2);
});

test('reply: cross-account 404, recipient locked, threading params passed upstream', async () => {
	assert.equal(
		(await handlers.reply(ctx({ token: tokenA, params: { id: '201' }, body: { text: 'hi' } }))).status,
		404
	);
	assert.equal(
		(await handlers.reply(ctx({
			token: tokenA, params: { id: '101' },
			body: { text: 'hi', to: ['someone-else@example.com'] },
		}))).status,
		403
	);
	sentCalls.length = 0;
	const ok = await handlers.reply(ctx({ token: tokenB, params: { id: '201' }, body: { text: 'thanks' } }));
	assert.equal(ok.status, 200);
	assert.equal(sentCalls[0].params.sendType, 'reply'); // upstream adds In-Reply-To/References from messageId
	assert.equal(sentCalls[0].params.emailId, 201);
	assert.deepEqual(sentCalls[0].params.receiveEmail, ['secret@service.example']);
	assert.equal(sentCalls[0].params.subject, 'Re: B private mail');
});

// ---------- admin ----------
test('admin endpoints: agent token 403, non-admin JWT 403, admin creates/lists/revokes', async () => {
	const createBody = { name: 'new-agent', userId: 2, accountId: 2, scopes: ['read'] };
	assert.equal((await handlers.adminCreateToken(ctx({ token: tokenA, body: createBody }))).status, 403);
	assert.equal((await handlers.adminCreateToken(ctx({ jwt: 'user-jwt', body: createBody }))).status, 403);
	assert.equal((await handlers.adminCreateToken(ctx({ body: createBody }))).status, 401);

	const createdRes = await handlers.adminCreateToken(ctx({ jwt: 'Bearer admin-jwt', body: createBody }));
	assert.equal(createdRes.status, 201);
	const created = (await bodyOf(createdRes)).data;
	assert.ok(created.token.startsWith('cma_'));

	const listRes = await handlers.adminListTokens(ctx({ jwt: 'admin-jwt' }));
	const listText = await listRes.text();
	assert.ok(!listText.includes(created.token));
	assert.ok(!listText.includes('token_hash'));

	assert.equal((await handlers.list(ctx({ token: created.token }))).status, 200);
	assert.equal(
		(await handlers.adminRevokeToken(ctx({ jwt: 'admin-jwt', params: { id: String(created.id) } }))).status,
		200
	);
	assert.equal((await handlers.list(ctx({ token: created.token }))).status, 401);
});

// ---------- audit hygiene ----------
test('audit contains no body, code, link, or token material', async () => {
	const rows = env.db._sqlite.prepare('SELECT * FROM agent_audit').all();
	assert.ok(rows.length > 5);
	const dump = JSON.stringify(rows);
	assert.ok(!dump.includes('482916'));
	assert.ok(!dump.includes('secret body'));
	assert.ok(!dump.includes(tokenA));
	assert.ok(!dump.includes('verify?token'));
	for (const row of rows) {
		assert.deepEqual(Object.keys(row).sort(), ['action', 'created_at', 'email_id', 'id', 'ip', 'result', 'token_id']);
	}
});
