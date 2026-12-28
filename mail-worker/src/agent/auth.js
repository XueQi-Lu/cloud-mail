// Agent authentication: Bearer agent token only (never a user JWT),
// plus the admin-JWT check used by /agent/admin/* endpoints.
import { verifyToken, touchLastUsed, isExpiringSoon } from './token-service.js';
import { writeAudit, hasExpiringReminderToday } from './audit.js';

export function parseBearer(headerValue) {
	if (!headerValue) return '';
	const value = String(headerValue).trim();
	const m = value.match(/^Bearer\s+(.+)$/i);
	return m ? m[1].trim() : '';
}

// Returns { ok:true, agent } or { ok:false, status, message }.
// Unknown / expired / revoked tokens are all 401 with the same message.
export async function authenticateAgent(c, now = new Date()) {
	const token = parseBearer(c.req.header('Authorization'));
	if (!token || !token.startsWith('cma_')) {
		return { ok: false, status: 401, message: 'unauthorized' };
	}
	const agent = await verifyToken(c, token, now);
	if (!agent) return { ok: false, status: 401, message: 'unauthorized' };

	// A request that names a different account than the token's binding
	// is rejected outright (query string here; body checked in handlers).
	const queryAccount = c.req.query?.('accountId') ?? c.req.query?.('account_id');
	if (queryAccount !== undefined && queryAccount !== '' && Number(queryAccount) !== agent.accountId) {
		await writeAudit(c, { tokenId: agent.tokenId, action: 'read', result: 'denied' }).catch(() => {});
		return { ok: false, status: 403, message: 'account mismatch' };
	}

	if (isExpiringSoon(agent, now)) {
		c.header?.('X-Agent-Token-Expires-At', agent.expiresAt);
		c.header?.('X-Agent-Token-Expiring', '1');
		try {
			if (!(await hasExpiringReminderToday(c, agent.tokenId))) {
				await writeAudit(c, { tokenId: agent.tokenId, action: 'token_expiring', result: 'ok' });
			}
		} catch { /* reminder is best-effort */ }
	}

	await touchLastUsed(c, agent, now);
	c.set?.('agent', agent);
	return { ok: true, agent };
}

export function hasScope(agent, scope) {
	return !!agent?.scopes?.includes(scope);
}

// Hono middleware form, for routes that prefer it over in-handler auth.
export function agentAuthMiddleware() {
	return async (c, next) => {
		const auth = await authenticateAgent(c);
		if (!auth.ok) return c.json({ code: auth.status, message: auth.message }, auth.status);
		return next();
	};
}

// Admin endpoints accept only a logged-in administrator JWT
// (same verification as security.js) — an agent token is always 403.
export async function requireAdmin(c, { jwtUtils, constant, KvConst } = {}) {
	const raw = String(c.req.header('Authorization') || '').trim();
	const token = parseBearer(raw) || raw;
	if (!token) return { ok: false, status: 401, message: 'unauthorized' };
	if (token.startsWith('cma_')) return { ok: false, status: 403, message: 'agent tokens cannot use admin endpoints' };
	if (!jwtUtils || !constant || !KvConst) return { ok: false, status: 500, message: 'admin auth not configured' };

	const payload = await jwtUtils.verifyToken(c, token).catch(() => null);
	if (!payload || payload.gen !== constant.AUTH_GEN) {
		return { ok: false, status: 401, message: 'unauthorized' };
	}
	const authInfo = await c.env.kv.get(KvConst.AUTH_INFO + payload.userId, { type: 'json' });
	if (!authInfo || !authInfo.tokens?.includes(payload.token)) {
		return { ok: false, status: 401, message: 'unauthorized' };
	}
	if (!c.env.admin || authInfo.user?.email !== c.env.admin) {
		return { ok: false, status: 403, message: 'administrator only' };
	}
	return { ok: true, user: authInfo.user };
}

export default { authenticateAgent, requireAdmin, hasScope };
