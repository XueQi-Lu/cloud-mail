// Deterministic verification-code / link extraction, run at read time only.
// Pure functions: no storage, no logging. Results must never be written to
// the audit log or the database by callers.

const KEYWORD_RE = /(验证码|校验码|动态码|安全码|确认码|verification\s*code|verify\s*code|one[-\s]?time\s*(?:code|password|passcode)?|passcode|otp|code)/gi;
const LINK_KEYWORD_RE = /(verify|confirm|activate|reset|token|magic|sign[-\s]?in|login|auth)/i;
const URL_RE = /https?:\/\/[^\s"'<>()\[\]{}]+/gi;

export function decodeEntities(s) {
	return String(s || '')
		.replace(/&#x([0-9a-fA-F]+);/g, (_, h) => safeCodePoint(parseInt(h, 16)))
		.replace(/&#(\d+);/g, (_, d) => safeCodePoint(parseInt(d, 10)))
		.replace(/&nbsp;/gi, ' ')
		.replace(/&amp;/gi, '&')
		.replace(/&lt;/gi, '<')
		.replace(/&gt;/gi, '>')
		.replace(/&quot;/gi, '"')
		.replace(/&#39;|&apos;/gi, "'");
}

function safeCodePoint(n) {
	try { return String.fromCodePoint(n); } catch { return ''; }
}

export function stripHtml(html) {
	if (!html) return '';
	return decodeEntities(
		String(html)
			.replace(/<script[\s\S]*?<\/script>/gi, ' ')
			.replace(/<style[\s\S]*?<\/style>/gi, ' ')
			.replace(/<br\s*\/?>/gi, '\n')
			.replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n')
			.replace(/<[^>]+>/g, ' ')
	).replace(/[ \t]+/g, ' ');
}

function extractUrls({ text, html }) {
	const urls = [];
	const push = (u) => {
		if (!u) return;
		const cleaned = decodeEntities(u).replace(/[.,;:!?，。；：！？)\]]+$/u, '');
		if (cleaned && !urls.includes(cleaned)) urls.push(cleaned);
	};
	if (html) {
		for (const m of String(html).matchAll(/href\s*=\s*["']([^"']+)["']/gi)) push(m[1]);
	}
	for (const src of [text, html]) {
		if (!src) continue;
		for (const m of String(src).matchAll(URL_RE)) push(m[0]);
	}
	return urls.filter((u) => /^https?:\/\//i.test(u));
}

// A digit run is a plausible code when it is 4-8 digits, not part of a
// longer number / decimal / date, and not a bare year.
function plausibleCodesIn(windowText, offsetBase = 0) {
	const out = [];
	for (const m of windowText.matchAll(/\d{4,8}/g)) {
		const digits = m[0];
		const start = m.index;
		const before = windowText[start - 1] || '';
		const after = windowText[start + digits.length] || '';
		if (/\d/.test(before) || /\d/.test(after)) continue; // longer run
		// Decimal / IP / version fragment, but a sentence-ending '.' is fine.
		if (before === '.' && /\d$/.test(windowText.slice(0, start - 1))) continue;
		if (after === '.' && /^\d/.test(windowText.slice(start + digits.length + 1))) continue;
		if (/[-/]/.test(after) && /^\d/.test(windowText.slice(start + digits.length + 1))) continue; // date head
		if (/[-/]/.test(before) && /\d$/.test(windowText.slice(0, start - 1))) continue; // date tail
		if (digits.length === 4 && /^(19|20)\d{2}$/.test(digits) && /^\s*年/.test(windowText.slice(start + 4))) continue;
		out.push({ code: digits, index: offsetBase + start });
	}
	return out;
}

function extractCodeFromText(body) {
	if (!body) return '';
	// 1) Keyword-adjacent codes win. Prefer a code shortly after the
	// keyword ("验证码：123456"), then one shortly before it
	// ("123456 is your verification code").
	let best = null;
	for (const m of body.matchAll(KEYWORD_RE)) {
		const kwStart = m.index;
		const kwEnd = kwStart + m[0].length;
		const afterWin = body.slice(kwEnd, kwEnd + 40);
		const after = plausibleCodesIn(afterWin, kwEnd)
			.filter((c) => !/^\s*(元|块|美元|円)/.test(body.slice(c.index + c.code.length)));
		if (after.length) {
			const cand = { ...after[0], dist: after[0].index - kwEnd, dir: 0 };
			if (!best || cand.dist < best.dist) best = cand;
			continue;
		}
		const beforeStart = Math.max(0, kwStart - 40);
		const beforeWin = body.slice(beforeStart, kwStart);
		const before = plausibleCodesIn(beforeWin, beforeStart);
		if (before.length) {
			const last = before[before.length - 1];
			const cand = { ...last, dist: kwStart - (last.index + last.code.length) + 100, dir: 1 };
			if (!best || cand.dist < best.dist) best = cand;
		}
	}
	if (best) {
		// A bare year next to a weak keyword ("code" in prose) is not a code.
		if (!(best.code.length === 4 && /^(19|20)\d{2}$/.test(best.code) && best.dist > 12)) {
			return best.code;
		}
	}
	// 2) Fallback: standalone 6-digit run, avoiding money / order contexts.
	for (const cand of plausibleCodesIn(body)) {
		if (cand.code.length !== 6) continue;
		const ctxBefore = body.slice(Math.max(0, cand.index - 24), cand.index);
		const ctxAfter = body.slice(cand.index + 6, cand.index + 30);
		if (/[¥$€£]\s*$/.test(ctxBefore)) continue;
		if (/^\s*(元|块|美元|円|\.00)/.test(ctxAfter)) continue;
		if (/(订单|order|单号|编号|no\.?|#)\s*[:：]?\s*$/i.test(ctxBefore)) continue;
		if (/^(.)\1{5}$/.test(cand.code)) continue; // 000000 / 111111 placeholders
		return cand.code;
	}
	return '';
}

export function extractCodeAndLink({ subject = '', text = '', html = '', content = '' } = {}) {
	const htmlBody = html || content || '';
	const plain = text && text.trim() ? text : stripHtml(htmlBody);
	const body = `${subject || ''}\n${plain}`;
	const code = extractCodeFromText(body);
	const urls = extractUrls({ text: plain, html: htmlBody });
	const link = urls.find((u) => LINK_KEYWORD_RE.test(u)) || '';
	return { code, link };
}

export default extractCodeAndLink;
