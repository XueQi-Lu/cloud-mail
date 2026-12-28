// Agent mail endpoints under /agent/* (externally /api/agent/*).
// Every query is pinned to the token's bound accountId + userId;
// a mail/attachment outside that binding is 404, never 403, so its
// existence is not leaked. Sending reuses upstream emailService.send.
import { authenticateAgent, requireAdmin, hasScope } from './auth.js';
import { createToken, listTokens, revokeToken } from './token-service.js';
import { extractCodeAndLink } from './code-extract.js';
import { writeAudit } from './audit.js';
import { checkAllowlist, checkSendRateLimit, recordSendAttempt } from './rate-limit.js';

const MAX_PAGE_SIZE = 50;
const MAX_ATTACHMENTS = 10;
const MAX_ATTACHMENT_TOTAL_BYTES = 10 * 1024 * 1024;
const MAX_RECIPIENTS = 50;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function json(c, status, data, message = 'success') {
	return c.json({ code: status, message, data: data ?? null }, status);
}
function fail(c, status, message) {
	return c.json({ code: status, message }, status);
}

async function audit(c, agent, action, result, emailId = null) {
	await writeAudit(c, { tokenId: agent?.tokenId ?? null, action, emailId, result }).catch(() => {});
}

function parseSize(raw) {
	const n = Number(raw);
	if (!Number.isInteger(n) || n <= 0) return 20;
	return Math.min(n, MAX_PAGE_SIZE);
}
function parseCursor(raw) {
	const n = Number(raw);
	return Number.isInteger(n) && n > 0 ? n : null;
}
function likePattern(value) {
	return '%' + String(value).replace(/[\\%_]/g, (ch) => '\\' + ch) + '%';
}
function asAddressList(value) {
	if (value === undefined || value === null) return [];
	const list = Array.isArray(value) ? value : [value];
	return list.map((v) => String(v).trim()).filter(Boolean);
}
function base64Bytes(b64) {
	const clean = String(b64 || '').replace(/^data:[^,]*,/, '').replace(/\s/g, '');
	if (!clean) return 0;
	const padding = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
	return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

function validateAttachments(raw) {
	if (raw === undefined || raw === null) return { ok: true, attachments: [] };
	if (!Array.isArray(raw)) return { ok: false, message: 'attachments must be an array' };
	if (raw.length > MAX_ATTACHMENTS) return { ok: false, message: `at most ${MAX_ATTACHMENTS} attachments` };
	let total = 0;
	const attachments = [];
	for (const item of raw) {
		const filename = String(item?.filename || '').trim();
		const content = item?.content;
		if (!filename || typeof content !== 'string' || !content) {
			return { ok: false, message: 'each attachment needs filename and base64 content' };
		}
		total += base64Bytes(content);
		if (total > MAX_ATTACHMENT_TOTAL_BYTES) {
			return { ok: false, message: 'attachments exceed 10MB total' };
		}
		attachments.push({
			filename,
			content,
			type: String(item?.type || item?.mimeType || 'application/octet-stream'),
		});
	}
	return { ok: true, attachments };
}

// Checks a request body cannot smuggle a different identity.
function checkBodyIdentity(body, agent) {
	const claimedAccount = body?.accountId ?? body?.account_id;
	if (claimedAccount !== undefined && claimedAccount !== null && Number(claimedAccount) !== agent.accountId) {
		return 'account mismatch';
	}
	const claimedFrom = body?.from ?? body?.fromEmail ?? body?.sender ?? body?.sendEmail;
	if (claimedFrom && String(claimedFrom).trim().toLowerCase() !== agent.accountEmail.toLowerCase()) {
		return 'from address must be the bound account';
	}
	return null;
}

function publicListRow(row) {
	return {
		emailId: row.email_id,
		subject: row.subject || '',
		sendEmail: row.send_email || '',
		name: row.name || '',
		toEmail: row.to_email || '',
		recipient: safeJson(row.recipient),
		type: row.type,
		unread: row.unread,
		createTime: row.create_time,
		attachmentCount: Number(row.attachment_count || 0),
	};
}
function safeJson(raw) {
	try { return JSON.parse(raw || '[]'); } catch { return []; }
}

export function createAgentHandlers(deps = {}) {
	const { emailService, r2Service, jwtUtils, constant, KvConst } = deps;
	const isDangerousAttType =
		deps.isDangerousAttType || ((t) => /svg|html|xml|javascript|ecmascript/i.test(String(t || '')));

	async function requireAgent(c, scope, action) {
		const auth = await authenticateAgent(c);
		if (!auth.ok) return { error: fail(c, auth.status, auth.message) };
		if (scope && !hasScope(auth.agent, scope)) {
			await audit(c, auth.agent, action, 'denied');
			return { error: fail(c, 403, `missing ${scope} scope`) };
		}
		return { agent: auth.agent };
	}

	async function findOwnedEmail(c, agent, emailId) {
		return c.env.db
			.prepare(
				`SELECT * FROM email
				 WHERE email_id = ? AND account_id = ? AND user_id = ? AND is_del = 0`
			)
			.bind(Number(emailId), agent.accountId, agent.userId)
			.first();
	}

	async function listOrSearch(c, isSearch) {
		const action = isSearch ? 'search' : 'list';
		const { agent, error } = await requireAgent(c, 'read', action);
		if (error) return error;
		const q = c.req.query();
		const folder = String(q.folder || 'inbox').toLowerCase();
		const type = folder === 'sent' ? 1 : 0;
		const size = parseSize(q.size);
		const cursor = parseCursor(q.cursor);

		const where = ['e.account_id = ?', 'e.user_id = ?', 'e.is_del = 0', 'e.type = ?'];
		const binds = [agent.accountId, agent.userId, type];
		if (cursor) { where.push('e.email_id < ?'); binds.push(cursor); }
		if (isSearch) {
			if (q.text) {
				where.push("(e.subject LIKE ? ESCAPE '\\' OR e.text LIKE ? ESCAPE '\\' OR e.content LIKE ? ESCAPE '\\')");
				const p = likePattern(q.text);
				binds.push(p, p, p);
			}
			if (q.from) { where.push("e.send_email LIKE ? ESCAPE '\\'"); binds.push(likePattern(q.from)); }
			if (q.subject) { where.push("e.subject LIKE ? ESCAPE '\\'"); binds.push(likePattern(q.subject)); }
			if (q.start) { where.push('e.create_time >= ?'); binds.push(String(q.start)); }
			if (q.end) {
				const end = String(q.end);
				where.push('e.create_time <= ?');
				binds.push(end.length === 10 ? `${end} 23:59:59` : end);
			}
		}
		const { results } = await c.env.db
			.prepare(
				`SELECT e.email_id, e.subject, e.send_email, e.name, e.to_email, e.recipient,
				        e.type, e.unread, e.create_time,
				        (SELECT COUNT(*) FROM attachments a
				          WHERE a.email_id = e.email_id AND a.account_id = e.account_id
				            AND a.type = 0 AND a.content_id IS NULL) AS attachment_count
				 FROM email e
				 WHERE ${where.join(' AND ')}
				 ORDER BY e.email_id DESC
				 LIMIT ?`
			)
			.bind(...binds, size + 1)
			.all();
		const rows = results || [];
		const page = rows.slice(0, size);
		await audit(c, agent, action, 'ok');
		return json(c, 200, {
			list: page.map(publicListRow),
			nextCursor: rows.length > size ? page[page.length - 1].email_id : null,
		});
	}

	async function readEmail(c) {
		const { agent, error } = await requireAgent(c, 'read', 'read');
		if (error) return error;
		const emailId = Number(c.req.param('id'));
		const row = Number.isInteger(emailId) ? await findOwnedEmail(c, agent, emailId) : null;
		if (!row) {
			await audit(c, agent, 'read', 'denied', Number.isInteger(emailId) ? emailId : null);
			return fail(c, 404, 'not found');
		}
		// Read-time extraction: never stored, never audited.
		const extracted = extractCodeAndLink({ subject: row.subject, text: row.text, content: row.content });
		await audit(c, agent, 'read', 'ok', row.email_id);
		return json(c, 200, {
			emailId: row.email_id,
			subject: row.subject || '',
			sendEmail: row.send_email || '',
			name: row.name || '',
			toEmail: row.to_email || '',
			recipient: safeJson(row.recipient),
			cc: safeJson(row.cc),
			type: row.type,
			unread: row.unread,
			createTime: row.create_time,
			messageId: row.message_id || '',
			inReplyTo: row.in_reply_to || '',
			text: row.text || '',
			html: row.content || '',
			extracted_code: row.code ? row.code : extracted.code,
			extracted_link: extracted.link,
		});
	}

	async function listAttachments(c) {
		const { agent, error } = await requireAgent(c, 'read', 'attachment');
		if (error) return error;
		const emailId = Number(c.req.param('id'));
		const email = Number.isInteger(emailId) ? await findOwnedEmail(c, agent, emailId) : null;
		if (!email) {
			await audit(c, agent, 'attachment', 'denied', Number.isInteger(emailId) ? emailId : null);
			return fail(c, 404, 'not found');
		}
		const { results } = await c.env.db
			.prepare(
				`SELECT att_id, filename, mime_type, size, create_time FROM attachments
				 WHERE email_id = ? AND account_id = ? AND user_id = ?
				   AND type = 0 AND content_id IS NULL
				 ORDER BY att_id ASC`
			)
			.bind(email.email_id, agent.accountId, agent.userId)
			.all();
		await audit(c, agent, 'attachment', 'ok', email.email_id);
		return json(c, 200, {
			list: (results || []).map((r) => ({
				attId: r.att_id,
				filename: r.filename || '',
				mimeType: r.mime_type || 'application/octet-stream',
				size: r.size,
				createTime: r.create_time,
				// No storage key / bare URL is ever exposed.
			})),
		});
	}

	async function downloadAttachment(c) {
		const { agent, error } = await requireAgent(c, 'read', 'attachment');
		if (error) return error;
		const emailId = Number(c.req.param('id'));
		const attId = Number(c.req.param('attId'));
		const email = Number.isInteger(emailId) ? await findOwnedEmail(c, agent, emailId) : null;
		const att = email && Number.isInteger(attId)
			? await c.env.db
					.prepare(
						`SELECT * FROM attachments
						 WHERE att_id = ? AND email_id = ? AND account_id = ? AND user_id = ?
						   AND type = 0 AND content_id IS NULL`
					)
					.bind(attId, email.email_id, agent.accountId, agent.userId)
					.first()
			: null;
		if (!email || !att) {
			await audit(c, agent, 'attachment', 'denied', Number.isInteger(emailId) ? emailId : null);
			return fail(c, 404, 'not found');
		}
		const obj = await r2Service.getObj(c, att.key);
		if (!obj) {
			await audit(c, agent, 'attachment', 'error', email.email_id);
			return fail(c, 404, 'not found');
		}
		let body;
		if (obj instanceof Response) body = obj.body;
		else if (obj instanceof ArrayBuffer || obj instanceof Uint8Array) body = obj;
		else if (obj.body) body = obj.body; // R2 object: stream, no bare link
		else if (typeof obj.arrayBuffer === 'function') body = await obj.arrayBuffer();
		else body = obj;

		const filename = att.filename || 'attachment';
		const asciiName = filename.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '');
		const headers = {
			'Content-Type': isDangerousAttType(att.mime_type) || !att.mime_type
				? 'application/octet-stream'
				: att.mime_type,
			'Content-Disposition': `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(filename)}`,
			'X-Content-Type-Options': 'nosniff',
			'Content-Security-Policy': 'sandbox',
			'Cache-Control': 'private, no-store',
		};
		if (att.size) headers['Content-Length'] = String(att.size);
		await audit(c, agent, 'attachment', 'ok', email.email_id);
		return new Response(body, { status: 200, headers });
	}

	async function markRead(c) {
		const { agent, error } = await requireAgent(c, 'read', 'mark_read');
		if (error) return error;
		const emailId = Number(c.req.param('id'));
		if (!Number.isInteger(emailId)) return fail(c, 404, 'not found');
		const res = await c.env.db
			.prepare('UPDATE email SET unread = 1 WHERE email_id = ? AND account_id = ? AND user_id = ? AND is_del = 0')
			.bind(emailId, agent.accountId, agent.userId)
			.run();
		if (!((res?.meta?.changes ?? 0) > 0)) {
			await audit(c, agent, 'mark_read', 'denied', emailId);
			return fail(c, 404, 'not found');
		}
		await audit(c, agent, 'mark_read', 'ok', emailId);
		return json(c, 200, { emailId, unread: 1 });
	}

	// Shared send path for /send and reply. Returns a Response.
	async function doSend(c, agent, action, { receiveEmail, ccEmail, bccEmail, subject, text, html, attachments, replyEmailId }) {
		const allRecipients = [...receiveEmail, ...ccEmail, ...bccEmail];
		const allow = checkAllowlist(allRecipients, c.env);
		if (!allow.ok) {
			await audit(c, agent, action, 'denied', replyEmailId || null);
			return fail(c, 403, 'recipient not in allowlist');
		}
		const rate = await checkSendRateLimit(c, agent.tokenId);
		if (!rate.ok) {
			await audit(c, agent, action, 'denied', replyEmailId || null);
			return fail(c, rate.status, rate.reason === 'daily_limit' ? 'daily send limit reached' : 'send rate limit reached');
		}
		await recordSendAttempt(c, agent.tokenId);
		try {
			const result = await emailService.send(
				c,
				{
					accountId: agent.accountId, // pinned to the token binding
					...(replyEmailId ? { sendType: 'reply', emailId: replyEmailId } : {}),
					receiveEmail,
					ccEmail,
					bccEmail,
					subject,
					text: text || '',
					content: html || '',
					attachments,
				},
				agent.userId
			);
			const sent = Array.isArray(result) ? result : result?.emails || [];
			await audit(c, agent, action, 'ok', sent[0]?.emailId || replyEmailId || null);
			return json(c, 200, {
				from: agent.accountEmail,
				sent: sent.map((e) => ({ emailId: e.emailId ?? null })),
			});
		} catch (err) {
			await audit(c, agent, action, 'error', replyEmailId || null);
			const status = Number.isInteger(err?.code) && err.code >= 400 && err.code < 600 ? err.code : 502;
			return fail(c, status, err?.message || 'send failed');
		}
	}

	function parseSendBody(c, body) {
		const receiveEmail = asAddressList(body?.to ?? body?.receiveEmail ?? body?.recipients);
		const ccEmail = asAddressList(body?.cc ?? body?.ccEmail);
		const bccEmail = asAddressList(body?.bcc ?? body?.bccEmail);
		const all = [...receiveEmail, ...ccEmail, ...bccEmail];
		if (!receiveEmail.length) return { error: fail(c, 400, 'recipients are required') };
		if (all.length > MAX_RECIPIENTS) return { error: fail(c, 400, 'too many recipients') };
		if (all.some((a) => !EMAIL_RE.test(a))) return { error: fail(c, 400, 'invalid recipient address') };
		const subject = String(body?.subject || '');
		const text = body?.text ? String(body.text) : '';
		const html = body?.html ? String(body.html) : body?.content ? String(body.content) : '';
		if (!text && !html) return { error: fail(c, 400, 'text or html body is required') };
		const attCheck = validateAttachments(body?.attachments);
		if (!attCheck.ok) return { error: fail(c, 400, attCheck.message) };
		return { receiveEmail, ccEmail, bccEmail, subject, text, html, attachments: attCheck.attachments };
	}

	async function sendEmail(c) {
		const { agent, error } = await requireAgent(c, 'send', 'send');
		if (error) return error;
		const body = await c.req.json().catch(() => null);
		if (!body) return fail(c, 400, 'invalid json');
		const identityProblem = checkBodyIdentity(body, agent);
		if (identityProblem) {
			await audit(c, agent, 'send', 'denied');
			return fail(c, 403, identityProblem);
		}
		const parsed = parseSendBody(c, body);
		if (parsed.error) return parsed.error;
		return doSend(c, agent, 'send', parsed);
	}

	async function replyEmail(c) {
		const { agent, error } = await requireAgent(c, 'send', 'reply');
		if (error) return error;
		const emailId = Number(c.req.param('id'));
		const original = Number.isInteger(emailId) ? await findOwnedEmail(c, agent, emailId) : null;
		if (!original) {
			await audit(c, agent, 'reply', 'denied', Number.isInteger(emailId) ? emailId : null);
			return fail(c, 404, 'not found');
		}
		const body = await c.req.json().catch(() => null);
		if (!body) return fail(c, 400, 'invalid json');
		const identityProblem = checkBodyIdentity(body, agent);
		if (identityProblem) {
			await audit(c, agent, 'reply', 'denied', original.email_id);
			return fail(c, 403, identityProblem);
		}
		// Reply recipient is the original sender; retargeting needs /send.
		const requested = asAddressList(body.to ?? body.receiveEmail ?? body.recipients);
		if (requested.length && !(requested.length === 1 && requested[0].toLowerCase() === String(original.send_email || '').toLowerCase())) {
			await audit(c, agent, 'reply', 'denied', original.email_id);
			return fail(c, 403, 'reply recipient must be the original sender');
		}
		const subject = body.subject
			? String(body.subject)
			: /^re\s*:/i.test(original.subject || '')
				? original.subject
				: `Re: ${original.subject || ''}`;
		const parsed = parseSendBody(c, { ...body, to: [original.send_email], subject });
		if (parsed.error) return parsed.error;
		return doSend(c, agent, 'reply', { ...parsed, replyEmailId: original.email_id });
	}

	async function adminCreateToken(c) {
		const admin = await requireAdmin(c, { jwtUtils, constant, KvConst });
		if (!admin.ok) return fail(c, admin.status, admin.message);
		const body = await c.req.json().catch(() => null);
		if (!body) return fail(c, 400, 'invalid json');
		try {
			const created = await createToken(c, body);
			await audit(c, null, 'admin_token_create', 'ok');
			return json(c, 201, created); // plaintext token appears only here
		} catch (err) {
			return fail(c, Number.isInteger(err?.code) ? err.code : 400, err?.message || 'create failed');
		}
	}

	async function adminListTokens(c) {
		const admin = await requireAdmin(c, { jwtUtils, constant, KvConst });
		if (!admin.ok) return fail(c, admin.status, admin.message);
		await audit(c, null, 'admin_token_list', 'ok');
		return json(c, 200, { list: await listTokens(c) });
	}

	async function adminRevokeToken(c) {
		const admin = await requireAdmin(c, { jwtUtils, constant, KvConst });
		if (!admin.ok) return fail(c, admin.status, admin.message);
		const id = Number(c.req.param('id'));
		if (!Number.isInteger(id) || !(await revokeToken(c, id))) return fail(c, 404, 'not found');
		await audit(c, null, 'admin_token_revoke', 'ok');
		return json(c, 200, { id, revoked: true });
	}

	return {
		list: (c) => listOrSearch(c, false),
		search: (c) => listOrSearch(c, true),
		read: readEmail,
		listAttachments,
		downloadAttachment,
		markRead,
		send: sendEmail,
		reply: replyEmail,
		adminCreateToken,
		adminListTokens,
		adminRevokeToken,
	};
}

export function registerAgentRoutes(app, deps) {
	const h = createAgentHandlers(deps);
	app.get('/agent/emails', h.list);
	app.get('/agent/emails/search', h.search);
	app.get('/agent/emails/:id', h.read);
	app.get('/agent/emails/:id/attachments', h.listAttachments);
	app.get('/agent/emails/:id/attachments/:attId', h.downloadAttachment);
	app.post('/agent/emails/:id/read', h.markRead);
	app.post('/agent/emails/:id/reply', h.reply);
	app.post('/agent/send', h.send);
	app.post('/agent/admin/tokens', h.adminCreateToken);
	app.get('/agent/admin/tokens', h.adminListTokens);
	app.delete('/agent/admin/tokens/:id', h.adminRevokeToken);
	return h;
}

// Self-register when loaded inside the worker (webs.js imports this file).
// Dynamic imports keep the pure handler factory importable by node --test
// outside the worker bundle, where upstream modules are absent.
try {
	const [appMod, emailServiceMod, r2ServiceMod, jwtUtilsMod, constantMod, kvConstMod, attHeadersMod] =
		await Promise.all([
			import('../hono/hono'),
			import('../service/email-service'),
			import('../service/r2-service'),
			import('../utils/jwt-utils'),
			import('../const/constant'),
			import('../const/kv-const'),
			import('../utils/att-headers'),
		]);
	registerAgentRoutes(appMod.default, {
		emailService: emailServiceMod.default,
		r2Service: r2ServiceMod.default,
		jwtUtils: jwtUtilsMod.default,
		constant: constantMod.default,
		KvConst: kvConstMod.default,
		isDangerousAttType: attHeadersMod.isDangerousAttType,
	});
} catch (err) {
	if (err?.code !== 'ERR_MODULE_NOT_FOUND' && !/Cannot find module/.test(String(err?.message))) {
		throw err;
	}
	// Outside the worker (unit tests): handlers are used via the factory.
}
