// Send rate limiting + optional recipient allowlist (default off).
// Daily cap counts audit 'send/reply ok' rows in D1 (strongly consistent);
// burst cap is a soft KV counter per minute (KV is eventually consistent).
import { countTodaySendOk } from './audit.js';

export const DEFAULT_DAILY_LIMIT = 50;
export const DEFAULT_BURST_LIMIT = 10;

function positiveInt(value, fallback) {
	const n = Number(value);
	return Number.isInteger(n) && n > 0 ? n : fallback;
}

export function parseAllowlist(env) {
	const raw = env?.AGENT_SEND_ALLOWLIST;
	if (!raw) return [];
	return String(raw)
		.split(',')
		.map((s) => s.trim().toLowerCase())
		.filter(Boolean);
}

// Entry forms: "user@example.com" exact, "example.com" / "@example.com" domain.
export function isRecipientAllowed(address, allowlist) {
	if (!allowlist || allowlist.length === 0) return true;
	const addr = String(address || '').trim().toLowerCase();
	if (!addr.includes('@')) return false;
	const domain = addr.split('@').pop();
	for (const entry of allowlist) {
		if (entry.includes('@') && !entry.startsWith('@')) {
			if (entry === addr) return true;
		} else if (entry.replace(/^@/, '') === domain) {
			return true;
		}
	}
	return false;
}

export function checkAllowlist(addresses, env) {
	const allowlist = parseAllowlist(env);
	const denied = (addresses || []).filter((a) => !isRecipientAllowed(a, allowlist));
	return { ok: denied.length === 0, denied, enabled: allowlist.length > 0 };
}

function burstKey(tokenId, now) {
	const stamp = now.toISOString().slice(0, 16).replace(/[-:T]/g, '');
	return `agent:send:${tokenId}:${stamp}`;
}

export async function checkSendRateLimit(c, tokenId, now = new Date()) {
	const dailyLimit = positiveInt(c?.env?.AGENT_SEND_DAILY_LIMIT, DEFAULT_DAILY_LIMIT);
	const sentToday = await countTodaySendOk(c, tokenId);
	if (sentToday >= dailyLimit) {
		return { ok: false, status: 429, reason: 'daily_limit', dailyLimit, sentToday };
	}
	const burstLimit = positiveInt(c?.env?.AGENT_SEND_BURST_LIMIT, DEFAULT_BURST_LIMIT);
	const kv = c?.env?.kv;
	if (kv) {
		const current = Number((await kv.get(burstKey(tokenId, now))) || 0);
		if (current >= burstLimit) {
			return { ok: false, status: 429, reason: 'burst_limit', burstLimit };
		}
	}
	return { ok: true, dailyLimit, sentToday, burstLimit };
}

export async function recordSendAttempt(c, tokenId, now = new Date()) {
	const kv = c?.env?.kv;
	if (!kv) return;
	try {
		const key = burstKey(tokenId, now);
		const current = Number((await kv.get(key)) || 0);
		await kv.put(key, String(current + 1), { expirationTtl: 180 });
	} catch {
		// Soft limiter: KV hiccups must not block mail.
	}
}

export default { checkAllowlist, checkSendRateLimit, recordSendAttempt };
