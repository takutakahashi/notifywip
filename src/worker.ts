import { Hono } from 'hono';
import type { MiddlewareHandler } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { secureHeaders } from 'hono/secure-headers';
import { zValidator } from '@hono/zod-validator';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { z } from 'zod';
import { randomBase64url, sha256, base64urlToBytes, bytesToBase64url } from './crypto';
import type { EncryptedEnvelope, StatusPayload } from './shared';
import { isSafeExternalUrl } from './url-policy';

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
}

type Variables = { userId: string; credentialId: string | null };
const app = new Hono<{ Bindings: Env; Variables: Variables }>();
const SESSION_COOKIE = 'notifywip_session';
const DAY = 86_400;
const PRF_SALT = 'ujtoJmNJ7cG3M3FMH-gFy2W8aM0yfJ1KYK-cQiEuE5M';

app.use('*', secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
    fontSrc: ["'self'", 'https://fonts.gstatic.com'],
    connectSrc: ["'self'"],
    imgSrc: ["'self'", 'data:'],
    objectSrc: ["'none'"],
    frameAncestors: ["'none'"],
  },
  strictTransportSecurity: 'max-age=31536000; includeSubDomains',
}));

const relyingParty = (requestUrl: string) => {
  const url = new URL(requestUrl);
  return { rpID: url.hostname, origin: url.origin };
};

const auth: MiddlewareHandler<{ Bindings: Env; Variables: Variables }> = async (c, next) => {
  const token = getCookie(c, SESSION_COOKIE);
  if (!token) return c.json({ error: 'Passkey authentication required' }, 401);
  const tokenHash = await sha256(token);
  const session = await c.env.DB.prepare('SELECT user_id, credential_id FROM sessions WHERE token_hash = ? AND expires_at > ?')
    .bind(tokenHash, Math.floor(Date.now() / 1000)).first<{ user_id: string; credential_id: string | null }>();
  if (!session) return c.json({ error: 'Session expired' }, 401);
  c.set('userId', session.user_id);
  c.set('credentialId', session.credential_id);
  await next();
};

const registrationSchema = z.object({ displayName: z.string().min(1).max(80) });

app.post('/api/auth/register/options', zValidator('json', registrationSchema), async (c) => {
  const { displayName } = c.req.valid('json');
  await c.env.DB.prepare("DELETE FROM users WHERE created_at < datetime('now', '-10 minutes') AND public_encryption_key IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)").run();
  const userId = crypto.randomUUID();
  await c.env.DB.prepare('INSERT INTO users (id, username, display_name, prf_salt) VALUES (?, ?, ?, ?)')
    .bind(userId, `passkey-${userId}`, displayName, PRF_SALT).run();
  const { rpID } = relyingParty(c.req.url);
  const options = await generateRegistrationOptions({
    rpName: 'NotifyWIP', rpID, userName: displayName, userDisplayName: displayName,
    userID: new TextEncoder().encode(userId),
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    supportedAlgorithmIDs: [-7, -257],
    extensions: { prf: { eval: { first: PRF_SALT } } } as unknown as AuthenticationExtensionsClientInputs,
  });
  await c.env.DB.prepare('INSERT INTO auth_challenges (id, user_id, kind, challenge, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(crypto.randomUUID(), userId, 'registration', options.challenge, Math.floor(Date.now() / 1000) + 300).run();
  return c.json({ userId, options });
});

app.post('/api/auth/register/cancel', async (c) => {
  const { userId } = await c.req.json<{ userId?: string }>();
  if (!userId) return c.json({ ok: true });
  await c.env.DB.prepare('DELETE FROM users WHERE id = ? AND public_encryption_key IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)')
    .bind(userId).run();
  return c.json({ ok: true });
});

app.post('/api/auth/register/verify', async (c) => {
  const body = await c.req.json<{ userId: string; response: Parameters<typeof verifyRegistrationResponse>[0]['response'] }>();
  const challenge = await c.env.DB.prepare("SELECT id, challenge FROM auth_challenges WHERE user_id = ? AND kind = 'registration' AND expires_at > ? ORDER BY expires_at DESC LIMIT 1")
    .bind(body.userId, Math.floor(Date.now() / 1000)).first<{ id: string; challenge: string }>();
  if (!challenge) return c.json({ error: 'Registration challenge expired' }, 400);
  const { rpID, origin } = relyingParty(c.req.url);
  let result: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    result = await verifyRegistrationResponse({ response: body.response, expectedChallenge: challenge.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
  } catch {
    await c.env.DB.prepare('DELETE FROM users WHERE id = ? AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)').bind(body.userId).run();
    return c.json({ error: 'Passkey verification failed' }, 400);
  }
  if (!result.verified || !result.registrationInfo) {
    await c.env.DB.prepare('DELETE FROM users WHERE id = ? AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)').bind(body.userId).run();
    return c.json({ error: 'Passkey verification failed' }, 400);
  }
  const info = result.registrationInfo;
  await c.env.DB.batch([
    c.env.DB.prepare('INSERT INTO passkeys (credential_id, user_id, public_key, counter, transports, device_type, backed_up, name) VALUES (?, ?, ?, ?, ?, ?, ?, (SELECT display_name FROM users WHERE id = ?))')
      .bind(info.credential.id, body.userId, bytesToBase64url(info.credential.publicKey), info.credential.counter, JSON.stringify(info.credential.transports ?? []), info.credentialDeviceType, info.credentialBackedUp ? 1 : 0, body.userId),
    c.env.DB.prepare('DELETE FROM auth_challenges WHERE id = ?').bind(challenge.id),
  ]);
  return c.json({ verified: true });
});

app.post('/api/auth/login/options', async (c) => {
  const { rpID } = relyingParty(c.req.url);
  const options = await generateAuthenticationOptions({
    rpID, userVerification: 'required',
    extensions: { prf: { eval: { first: PRF_SALT } } } as unknown as AuthenticationExtensionsClientInputs,
  });
  const authId = crypto.randomUUID();
  await c.env.DB.prepare('INSERT INTO login_challenges (id, challenge, expires_at) VALUES (?, ?, ?)')
    .bind(authId, options.challenge, Math.floor(Date.now() / 1000) + 300).run();
  return c.json({ authId, options });
});

app.post('/api/auth/login/verify', async (c) => {
  const body = await c.req.json<{ authId: string; response: Parameters<typeof verifyAuthenticationResponse>[0]['response'] }>();
  const challenge = await c.env.DB.prepare('SELECT id, challenge FROM login_challenges WHERE id = ? AND expires_at > ?')
    .bind(body.authId, Math.floor(Date.now() / 1000)).first<{ id: string; challenge: string }>();
  type StoredPasskey = { credential_id: string; user_id: string; public_key: string; counter: number; transports: string };
  let passkey = await c.env.DB.prepare('SELECT credential_id, user_id, public_key, counter, transports FROM passkeys WHERE credential_id = ?')
    .bind(body.response.id).first<{ credential_id: string; user_id: string; public_key: string; counter: number; transports: string }>();
  if (!challenge) return c.json({ error: 'Authentication challenge expired. Choose your Passkey again.', code: 'challenge_expired' }, 400);
  const userHandle = body.response.response.userHandle;
  let decodedUserHandle: string | undefined;
  if (!passkey && userHandle) {
    try {
      decodedUserHandle = new TextDecoder('utf-8', { fatal: true }).decode(base64urlToBytes(userHandle));
      passkey = await c.env.DB.prepare('SELECT credential_id, user_id, public_key, counter, transports FROM passkeys WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
        .bind(decodedUserHandle).first<StoredPasskey>();
    } catch {
      // An invalid user handle is treated the same as an unknown credential.
    }
  }
  if (!passkey) {
    console.warn('Unknown Passkey credential', {
      credentialIdPrefix: body.response.id.slice(0, 12),
      hasUserHandle: Boolean(userHandle),
      decodedUserHandle,
    });
    return c.json({ error: 'This Passkey is no longer registered. Remove the old NotifyWIP Passkey from your provider, then use the newly registered one.', code: 'credential_not_found' }, 404);
  }
  const { rpID, origin } = relyingParty(c.req.url);
  const result = await verifyAuthenticationResponse({
    response: body.response, expectedChallenge: challenge.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
    credential: { id: passkey.credential_id, publicKey: base64urlToBytes(passkey.public_key), counter: passkey.counter, transports: JSON.parse(passkey.transports) },
  });
  if (!result.verified) return c.json({ error: 'Passkey verification failed' }, 401);
  const sessionToken = randomBase64url(32);
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE passkeys SET counter = ? WHERE credential_id = ?').bind(result.authenticationInfo.newCounter, passkey.credential_id),
    c.env.DB.prepare('DELETE FROM login_challenges WHERE id = ?').bind(challenge.id),
    c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, credential_id, expires_at) VALUES (?, ?, ?, ?)').bind(await sha256(sessionToken), passkey.user_id, passkey.credential_id, Math.floor(Date.now() / 1000) + DAY * 7),
  ]);
  setCookie(c, SESSION_COOKIE, sessionToken, { httpOnly: true, secure: true, sameSite: 'Strict', path: '/', maxAge: DAY * 7 });
  return c.json({ verified: true });
});

app.post('/api/auth/logout', auth, async (c) => {
  const token = getCookie(c, SESSION_COOKIE);
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
  deleteCookie(c, SESSION_COOKIE, { path: '/' });
  return c.json({ ok: true });
});

app.get('/api/me', auth, async (c) => {
  const user = await c.env.DB.prepare('SELECT id, username, display_name, public_encryption_key IS NOT NULL AS ready FROM users WHERE id = ?').bind(c.get('userId')).first();
  return c.json(user);
});

app.put('/api/key-bundle', auth, async (c) => {
  const body = await c.req.json<{ publicKey: string; wrappedPrivateKey: string }>();
  if (!body.publicKey?.startsWith('MI') || body.wrappedPrivateKey.length > 10000) return c.json({ error: 'Invalid key bundle' }, 400);
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE users SET public_encryption_key = ?, wrapped_private_key = ? WHERE id = ? AND public_encryption_key IS NULL').bind(body.publicKey, body.wrappedPrivateKey, c.get('userId')),
    c.env.DB.prepare('UPDATE passkeys SET wrapped_private_key = ? WHERE credential_id = ? AND user_id = ?').bind(body.wrappedPrivateKey, c.get('credentialId'), c.get('userId')),
  ]);
  return c.json({ ok: true });
});

app.get('/api/key-bundle', auth, async (c) => {
  const bundle = await c.env.DB.prepare('SELECT COALESCE(passkeys.wrapped_private_key, users.wrapped_private_key) AS wrapped_private_key FROM users LEFT JOIN passkeys ON passkeys.credential_id = ? WHERE users.id = ?')
    .bind(c.get('credentialId'), c.get('userId')).first<{ wrapped_private_key: string }>();
  return c.json(bundle);
});

app.get('/api/passkeys', auth, async (c) => {
  const rows = await c.env.DB.prepare('SELECT credential_id AS id, name, created_at, credential_id = ? AS current FROM passkeys WHERE user_id = ? ORDER BY created_at DESC')
    .bind(c.get('credentialId'), c.get('userId')).all();
  return c.json(rows.results);
});

app.post('/api/passkey-invitations', auth, async (c) => {
  const { encryptedPrivateKey } = await c.req.json<{ encryptedPrivateKey: string }>();
  if (!encryptedPrivateKey || encryptedPrivateKey.length > 15000) return c.json({ error: 'Invalid encrypted key' }, 400);
  const token = randomBase64url(32);
  await c.env.DB.prepare('INSERT INTO passkey_invitations (id, token_hash, user_id, encrypted_private_key, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(crypto.randomUUID(), await sha256(token), c.get('userId'), encryptedPrivateKey, Math.floor(Date.now() / 1000) + 900).run();
  return c.json({ token, expiresIn: 900 });
});

app.post('/api/passkey-invitations/options', async (c) => {
  const { token, name } = await c.req.json<{ token: string; name: string }>();
  const invitation = await c.env.DB.prepare('SELECT id, user_id FROM passkey_invitations WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL')
    .bind(await sha256(token), Math.floor(Date.now() / 1000)).first<{ id: string; user_id: string }>();
  if (!invitation) return c.json({ error: 'Invitation is invalid or expired' }, 410);
  const { rpID } = relyingParty(c.req.url);
  const options = await generateRegistrationOptions({ rpName: 'NotifyWIP', rpID, userName: name, userDisplayName: name, userID: new TextEncoder().encode(invitation.user_id), attestationType: 'none', authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, supportedAlgorithmIDs: [-7, -257], extensions: { prf: { eval: { first: PRF_SALT } } } as unknown as AuthenticationExtensionsClientInputs });
  await c.env.DB.prepare('UPDATE passkey_invitations SET challenge = ? WHERE id = ?').bind(options.challenge, invitation.id).run();
  return c.json({ options });
});

app.post('/api/passkey-invitations/verify', async (c) => {
  const body = await c.req.json<{ token: string; name: string; response: Parameters<typeof verifyRegistrationResponse>[0]['response'] }>();
  const invitation = await c.env.DB.prepare('SELECT id, user_id, encrypted_private_key, challenge FROM passkey_invitations WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL')
    .bind(await sha256(body.token), Math.floor(Date.now() / 1000)).first<{ id: string; user_id: string; encrypted_private_key: string; challenge: string }>();
  if (!invitation?.challenge) return c.json({ error: 'Invitation is invalid or expired' }, 410);
  const { rpID, origin } = relyingParty(c.req.url);
  const result = await verifyRegistrationResponse({ response: body.response, expectedChallenge: invitation.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
  if (!result.verified || !result.registrationInfo) return c.json({ error: 'Passkey verification failed' }, 400);
  const info = result.registrationInfo;
  await c.env.DB.prepare('INSERT INTO passkeys (credential_id, user_id, public_key, counter, transports, device_type, backed_up, name) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .bind(info.credential.id, invitation.user_id, bytesToBase64url(info.credential.publicKey), info.credential.counter, JSON.stringify(info.credential.transports ?? []), info.credentialDeviceType, info.credentialBackedUp ? 1 : 0, body.name).run();
  return c.json({ credentialId: info.credential.id, encryptedPrivateKey: invitation.encrypted_private_key });
});

app.post('/api/passkey-invitations/complete', async (c) => {
  const { token, credentialId, wrappedPrivateKey } = await c.req.json<{ token: string; credentialId: string; wrappedPrivateKey: string }>();
  const invitation = await c.env.DB.prepare('SELECT id, user_id FROM passkey_invitations WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL')
    .bind(await sha256(token), Math.floor(Date.now() / 1000)).first<{ id: string; user_id: string }>();
  if (!invitation) return c.json({ error: 'Invitation is invalid or expired' }, 410);
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE passkeys SET wrapped_private_key = ? WHERE credential_id = ? AND user_id = ?').bind(wrappedPrivateKey, credentialId, invitation.user_id),
    c.env.DB.prepare('UPDATE passkey_invitations SET used_at = CURRENT_TIMESTAMP, credential_id = ? WHERE id = ?').bind(credentialId, invitation.id),
  ]);
  return c.json({ ok: true });
});

app.get('/api/statuses', auth, async (c) => {
  const rows = await c.env.DB.prepare('SELECT status_updates.id, status_updates.agent_id, agents.name AS agent_name, agents.url AS agent_url, status_updates.ciphertext, status_updates.created_at, status_updates.read_at FROM status_updates JOIN agents ON agents.id = status_updates.agent_id WHERE status_updates.user_id = ? AND agents.archived_at IS NULL ORDER BY status_updates.created_at DESC, status_updates.rowid DESC LIMIT 200').bind(c.get('userId')).all();
  return c.json(rows.results);
});

const archiveCandidatesSchema = z.object({ agentIds: z.array(z.string().uuid()).max(200) });

app.post('/api/agents/archive-stale', auth, zValidator('json', archiveCandidatesSchema), async (c) => {
  const { agentIds } = c.req.valid('json');
  if (!agentIds.length) return c.json({ archivedAgentIds: [] });
  const placeholders = agentIds.map(() => '?').join(', ');
  const archived = await c.env.DB.prepare(`UPDATE agents SET archived_at = CURRENT_TIMESTAMP WHERE user_id = ? AND id IN (${placeholders}) AND last_seen_at <= datetime('now', '-5 minutes') AND (archived_at IS NULL OR last_seen_at > archived_at) RETURNING id`)
    .bind(c.get('userId'), ...agentIds).all<{ id: string }>();
  return c.json({ archivedAgentIds: archived.results.map((agent) => agent.id) });
});

app.patch('/api/agents/archive', auth, zValidator('json', archiveCandidatesSchema), async (c) => {
  const { agentIds } = c.req.valid('json');
  if (!agentIds.length) return c.json({ archivedAgentIds: [] });
  const placeholders = agentIds.map(() => '?').join(', ');
  const archived = await c.env.DB.prepare(`UPDATE agents SET archived_at = CURRENT_TIMESTAMP WHERE user_id = ? AND id IN (${placeholders}) AND archived_at IS NULL RETURNING id`)
    .bind(c.get('userId'), ...agentIds).all<{ id: string }>();
  return c.json({ archivedAgentIds: archived.results.map((agent) => agent.id) });
});

app.patch('/api/agents/read-and-archive', auth, zValidator('json', archiveCandidatesSchema), async (c) => {
  const { agentIds } = c.req.valid('json');
  if (!agentIds.length) return c.json({ ok: true });
  const placeholders = agentIds.map(() => '?').join(', ');
  const userId = c.get('userId');
  await c.env.DB.batch([
    c.env.DB.prepare(`UPDATE status_updates SET read_at = unixepoch() WHERE user_id = ? AND agent_id IN (${placeholders}) AND read_at IS NULL`)
      .bind(userId, ...agentIds),
    c.env.DB.prepare(`UPDATE agents SET archived_at = CURRENT_TIMESTAMP WHERE user_id = ? AND id IN (${placeholders}) AND archived_at IS NULL`)
      .bind(userId, ...agentIds),
  ]);
  return c.json({ ok: true });
});

const readStatusesSchema = z.object({ statusIds: z.array(z.string().uuid()).min(1).max(200) });

app.patch('/api/statuses/read', auth, zValidator('json', readStatusesSchema), async (c) => {
  const { statusIds } = c.req.valid('json');
  const placeholders = statusIds.map(() => '?').join(', ');
  await c.env.DB.prepare(`UPDATE status_updates SET read_at = unixepoch() WHERE user_id = ? AND id IN (${placeholders}) AND read_at IS NULL`)
    .bind(c.get('userId'), ...statusIds).run();
  return c.json({ ok: true });
});

app.patch('/api/agents/:id/archive', auth, async (c) => {
  const result = await c.env.DB.prepare('UPDATE agents SET archived_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?')
    .bind(c.req.param('id'), c.get('userId')).run();
  if (!result.meta.changes) return c.json({ error: 'Agent not found' }, 404);
  return c.json({ ok: true });
});

app.post('/api/tokens', auth, async (c) => {
  const { name } = await c.req.json<{ name: string }>();
  if (!name || name.length > 60) return c.json({ error: 'Token name is required' }, 400);
  const token = `nw_${randomBase64url(32)}`;
  await c.env.DB.prepare('INSERT INTO api_tokens (id, user_id, name, token_hash, prefix) VALUES (?, ?, ?, ?, ?)')
    .bind(crypto.randomUUID(), c.get('userId'), name, await sha256(token), token.slice(0, 10)).run();
  return c.json({ token });
});

app.get('/api/tokens', auth, async (c) => {
  const rows = await c.env.DB.prepare('SELECT id, name, prefix, last_used_at, created_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC').bind(c.get('userId')).all();
  return c.json(rows.results);
});

const statusSchema = z.object({
  agent_id: z.string().uuid(),
  title: z.string().min(1).max(160),
  status: z.enum(['in_progress', 'done', 'need_action']),
  tasks: z.array(z.object({ status: z.enum(['in_progress', 'done', 'need_action']), comment: z.string().min(1).max(2000), timestamp: z.string().datetime() })).max(100),
  links: z.array(z.object({
    label: z.string().min(1).max(120),
    url: z.string().max(2048).refine(isSafeExternalUrl, 'URL must use http or https'),
  })).max(20).optional(),
});

const encryptStatus = async (publicKeyDer: string, payload: StatusPayload): Promise<EncryptedEnvelope> => {
  const rsaKey = await crypto.subtle.importKey('spki', base64urlToBytes(publicKeyDer), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, new TextEncoder().encode(JSON.stringify(payload)));
  const rawAes = await crypto.subtle.exportKey('raw', aesKey);
  const wrappedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, rsaKey, rawAes);
  return { version: 1, algorithm: 'RSA-OAEP-256+A256GCM', wrappedKey: bytesToBase64url(new Uint8Array(wrappedKey)), iv: bytesToBase64url(iv), ciphertext: bytesToBase64url(new Uint8Array(ciphertext)) };
};

app.post('/mcp', async (c) => {
  const authorization = c.req.header('authorization');
  if (!authorization?.startsWith('Bearer ')) return c.json({ jsonrpc: '2.0', error: { code: -32001, message: 'Bearer token required' }, id: null }, 401);
  const tokenHash = await sha256(authorization.slice(7));
  const apiToken = await c.env.DB.prepare('SELECT api_tokens.id, api_tokens.user_id, users.public_encryption_key FROM api_tokens JOIN users ON users.id = api_tokens.user_id WHERE token_hash = ?')
    .bind(tokenHash).first<{ id: string; user_id: string; public_encryption_key: string | null }>();
  if (!apiToken) return c.json({ jsonrpc: '2.0', error: { code: -32001, message: 'Invalid API token' }, id: null }, 401);
  const request = await c.req.json<{ jsonrpc: '2.0'; id?: string | number; method: string; params?: { name?: string; arguments?: unknown } }>();
  if (request.method === 'notifications/initialized') return c.body(null, 202);
  if (request.method === 'initialize') {
    const sessionId = crypto.randomUUID();
    const agentId = crypto.randomUUID();
    await c.env.DB.prepare('INSERT INTO mcp_sessions (id, user_id, token_id, agent_id) VALUES (?, ?, ?, ?)').bind(sessionId, apiToken.user_id, apiToken.id, agentId).run();
    c.header('Mcp-Session-Id', sessionId);
    return c.json({ jsonrpc: '2.0', id: request.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'notifywip', version: '0.1.0' } } });
  }
  if (request.method === 'tools/list') return c.json({
    jsonrpc: '2.0',
    id: request.id,
    result: {
      tools: [{
        name: 'start_agent',
        description: 'Start a new agent run, optionally linking its operation page, and receive the agent_id required by publish_status',
        inputSchema: { type: 'object', properties: { name: { type: 'string', description: 'Human-readable agent or run name' }, url: { type: 'string', format: 'uri', description: 'Optional HTTP(S) URL for this agent operation page' } }, required: ['name'] },
      }, {
        name: 'publish_status',
        description: 'Publish an encrypted AI work status and its chronological task updates',
        inputSchema: {
          type: 'object',
          properties: {
            agent_id: { type: 'string', description: 'ID returned by start_agent' },
            title: { type: 'string' },
            status: { type: 'string', enum: ['in_progress', 'done', 'need_action'] },
            tasks: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  status: { type: 'string', enum: ['in_progress', 'done', 'need_action'] },
                  comment: { type: 'string' },
                  timestamp: { type: 'string', format: 'date-time' },
                },
                required: ['status', 'comment', 'timestamp'],
              },
            },
            links: {
              type: 'array',
              description: 'Optional links shown with this notification',
              maxItems: 20,
              items: {
                type: 'object',
                properties: {
                  label: { type: 'string', description: 'Human-readable link label' },
                  url: { type: 'string', format: 'uri', description: 'HTTP(S) URL to open' },
                },
                required: ['label', 'url'],
              },
            },
          },
          required: ['agent_id', 'title', 'status', 'tasks'],
        },
      }],
    },
  });
  if (request.method === 'tools/call' && request.params?.name === 'start_agent') {
    const parsed = z.object({
      name: z.string().min(1).max(120),
      url: z.string().max(2048).refine(isSafeExternalUrl, 'URL must use http or https').optional(),
    }).safeParse(request.params.arguments);
    if (!parsed.success) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32602, message: z.prettifyError(parsed.error) } });
    const sessionId = c.req.header('Mcp-Session-Id');
    if (!sessionId) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'Mcp-Session-Id required. Initialize the MCP session first.' } });
    const session = await c.env.DB.prepare('SELECT agent_id FROM mcp_sessions WHERE id = ? AND token_id = ? AND user_id = ?')
      .bind(sessionId, apiToken.id, apiToken.user_id).first<{ agent_id: string }>();
    if (!session) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'MCP session not found. Initialize a new session.' } });
    const result = await c.env.DB.prepare('INSERT OR IGNORE INTO agents (id, user_id, token_id, name, url) VALUES (?, ?, ?, ?, ?)')
      .bind(session.agent_id, apiToken.user_id, apiToken.id, parsed.data.name, parsed.data.url ?? null).run();
    await c.env.DB.prepare('UPDATE mcp_sessions SET last_seen_at = CURRENT_TIMESTAMP WHERE id = ?').bind(sessionId).run();
    const reused = !result.meta.changes;
    const message = reused
      ? `Agent already started: ${session.agent_id}. Reusing this agent_id for the current MCP session.`
      : `Agent started: ${session.agent_id}. Use this agent_id for every publish_status call in this run.`;
    return c.json({ jsonrpc: '2.0', id: request.id, result: { content: [{ type: 'text', text: message }], structuredContent: { agent_id: session.agent_id, reused } } });
  }
  if (request.method === 'tools/call' && request.params?.name === 'publish_status') {
    if (!apiToken.public_encryption_key) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32002, message: 'Account encryption is not initialized' } });
    const parsed = statusSchema.safeParse(request.params.arguments);
    if (!parsed.success) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32602, message: z.prettifyError(parsed.error) } });
    const { agent_id: agentId, ...payload } = parsed.data;
    const agent = await c.env.DB.prepare('SELECT id FROM agents WHERE id = ? AND token_id = ? AND user_id = ?').bind(agentId, apiToken.id, apiToken.user_id).first();
    if (!agent) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32602, message: 'Unknown agent_id. Call start_agent first.' } });
    const envelope = await encryptStatus(apiToken.public_encryption_key, payload);
    const id = crypto.randomUUID();
    await c.env.DB.batch([
      c.env.DB.prepare('INSERT INTO status_updates (id, user_id, token_id, agent_id, ciphertext) VALUES (?, ?, ?, ?, ?)').bind(id, apiToken.user_id, apiToken.id, agentId, JSON.stringify(envelope)),
      c.env.DB.prepare('UPDATE agents SET last_seen_at = CURRENT_TIMESTAMP, archived_at = NULL WHERE id = ?').bind(agentId),
      c.env.DB.prepare('UPDATE api_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').bind(apiToken.id),
    ]);
    return c.json({ jsonrpc: '2.0', id: request.id, result: { content: [{ type: 'text', text: `Status published: ${id}` }], structuredContent: { id } } });
  }
  return c.json({ jsonrpc: '2.0', id: request.id ?? null, error: { code: -32601, message: 'Method not found' } });
});

app.all('*', (c) => c.env.ASSETS.fetch(c.req.raw));

export default {
  fetch: app.fetch,
  scheduled(_controller: ScheduledController, env: Env, context: ExecutionContext) {
    context.waitUntil(env.DB.prepare("DELETE FROM mcp_sessions WHERE last_seen_at < datetime('now', '-7 days')").run());
  },
};
