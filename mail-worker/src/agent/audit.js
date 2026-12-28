// Agent audit log. Only ids / action / result / ip are recorded —
// never message bodies, verification codes, or token material.
import { ensureTables } from './token-service.js';

const ACTIONS = new Set([
	'list', 'search', 'read', 'send', 'reply', 'attachment', 'mark_read',
	'token_expiring', 'admin_token_create', 'admin_token_revoke', 'admin_token_list',
]);
const RESULTS = new Set(['ok', 'denied', 'error']);

export function clientIp(c) {
	const cf = c?.req?.header?.('CF-Connecting-IP');
	if (cf) return String(cf).slice(0, 64);
	const xff = c?.req?.header?.('x-forwarded-for');
	if (xff) return String(xff).split(',')[0].trim().slice(0, 64);
	return null;
}

export async function writeAudit(c, { tokenId = null, action, emailId = null, result = 'ok' } = {}) {
	if (!ACTIONS.has(action) || !RESULTS.has(result)) return;
	await ensureTables(c);
	await c.env.db
		.prepare('INSERT INTO agent_audit (token_id, action, email_id, result, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)')
		.bind(
			tokenId ? Number(tokenId) : null,
			action,
			emailId ? Number(emailId) : null,
			result,
			clientIp(c),
			new Date().toISOString()
		)
		.run();
	await maybeCleanup(c);
}

// Opportunistic 90-day retention, at most once per day (KV marker),
// so no scheduled-handler change is needed upstream.
export async function maybeCleanup(c) {
	try {
		const kv = c?.env?.kv;
		if (!kv) return;
		const day = new Date().toISOString().slice(0, 10);
		const key = `agent:audit-cleanup:${day}`;
		if (await kv.get(key)) return;
		await c.env.db
			.prepare("DELETE FROM agent_audit WHERE created_at < datetime('now', '-90 days')")
			.run();
		await kv.put(key, '1', { expirationTtl: 2 * 24 * 60 * 60 });
	} catch {
		// Cleanup must never fail the request it rode along with.
	}
}

export async function countTodaySendOk(c, tokenId) {
	await ensureTables(c);
	const row = await c.env.db
		.prepare(
			`SELECT COUNT(*) AS n FROM agent_audit
			 WHERE token_id = ? AND action IN ('send', 'reply') AND result = 'ok'
			   AND date(created_at) = date('now')`
		)
		.bind(Number(tokenId))
		.first();
	return Number(row?.n || 0);
}

export async function hasExpiringReminderToday(c, tokenId) {
	await ensureTables(c);
	const row = await c.env.db
		.prepare(
			`SELECT id FROM agent_audit
			 WHERE token_id = ? AND action = 'token_expiring' AND date(created_at) = date('now')
			 LIMIT 1`
		)
		.bind(Number(tokenId))
		.first();
	return !!row;
}

export default { writeAudit, countTodaySendOk };
