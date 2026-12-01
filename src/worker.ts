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
import type { AuthenticatorTransportFuture } from '@simplewebauthn/server';
import { z } from 'zod';
import { randomBase64url, sha256, base64urlToBytes, bytesToBase64url } from './crypto';
import type { EncryptedEnvelope, StatusPayload } from './shared';

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
}

type Variables = { userId: string };
const app = new Hono<{ Bindings: Env; Variables: Variables }>();
const SESSION_COOKIE = 'notifywip_session';
const DAY = 86_400;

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
  const session = await c.env.DB.prepare('SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?')
    .bind(tokenHash, Math.floor(Date.now() / 1000)).first<{ user_id: string }>();
  if (!session) return c.json({ error: 'Session expired' }, 401);
  c.set('userId', session.user_id);
  await next();
};

const registrationSchema = z.object({ username: z.string().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/), displayName: z.string().min(1).max(80) });

app.post('/api/auth/register/options', zValidator('json', registrationSchema), async (c) => {
  const { username, displayName } = c.req.valid('json');
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM users WHERE created_at < datetime('now', '-10 minutes') AND public_encryption_key IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)"),
    c.env.DB.prepare('DELETE FROM users WHERE username = ? COLLATE NOCASE AND public_encryption_key IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)').bind(username),
  ]);
  const existing = await c.env.DB.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE').bind(username).first();
  if (existing) return c.json({ error: 'This username is already registered' }, 409);
  const userId = crypto.randomUUID();
  const prfSalt = randomBase64url();
  await c.env.DB.prepare('INSERT INTO users (id, username, display_name, prf_salt) VALUES (?, ?, ?, ?)')
    .bind(userId, username, displayName, prfSalt).run();
  const { rpID } = relyingParty(c.req.url);
  const options = await generateRegistrationOptions({
    rpName: 'NotifyWIP', rpID, userName: username, userDisplayName: displayName,
    userID: new TextEncoder().encode(userId),
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    supportedAlgorithmIDs: [-7, -257],
    extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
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
    c.env.DB.prepare('INSERT INTO passkeys (credential_id, user_id, public_key, counter, transports, device_type, backed_up) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(info.credential.id, body.userId, bytesToBase64url(info.credential.publicKey), info.credential.counter, JSON.stringify(info.credential.transports ?? []), info.credentialDeviceType, info.credentialBackedUp ? 1 : 0),
    c.env.DB.prepare('DELETE FROM auth_challenges WHERE id = ?').bind(challenge.id),
  ]);
  return c.json({ verified: true });
});

const loginOptionsSchema = z.object({ username: z.string().min(1).max(64) });
app.post('/api/auth/login/options', zValidator('json', loginOptionsSchema), async (c) => {
  const { username } = c.req.valid('json');
  const user = await c.env.DB.prepare('SELECT id, prf_salt FROM users WHERE username = ? COLLATE NOCASE').bind(username).first<{ id: string; prf_salt: string }>();
  if (!user) return c.json({ error: 'No account matches that username' }, 404);
  const credentials = await c.env.DB.prepare('SELECT credential_id, transports FROM passkeys WHERE user_id = ?').bind(user.id).all<{ credential_id: string; transports: string }>();
  const { rpID } = relyingParty(c.req.url);
  const options = await generateAuthenticationOptions({
    rpID, userVerification: 'required',
    allowCredentials: credentials.results.map((credential) => ({ id: credential.credential_id, transports: JSON.parse(credential.transports) as AuthenticatorTransportFuture[] })),
    extensions: { prf: { eval: { first: user.prf_salt } } } as unknown as AuthenticationExtensionsClientInputs,
  });
  await c.env.DB.prepare('INSERT INTO auth_challenges (id, user_id, kind, challenge, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(crypto.randomUUID(), user.id, 'authentication', options.challenge, Math.floor(Date.now() / 1000) + 300).run();
  return c.json({ userId: user.id, options });
});

app.post('/api/auth/login/verify', async (c) => {
  const body = await c.req.json<{ userId: string; response: Parameters<typeof verifyAuthenticationResponse>[0]['response'] }>();
  const challenge = await c.env.DB.prepare("SELECT id, challenge FROM auth_challenges WHERE user_id = ? AND kind = 'authentication' AND expires_at > ? ORDER BY expires_at DESC LIMIT 1")
    .bind(body.userId, Math.floor(Date.now() / 1000)).first<{ id: string; challenge: string }>();
  const passkey = await c.env.DB.prepare('SELECT credential_id, public_key, counter, transports FROM passkeys WHERE credential_id = ? AND user_id = ?')
    .bind(body.response.id, body.userId).first<{ credential_id: string; public_key: string; counter: number; transports: string }>();
  if (!challenge || !passkey) return c.json({ error: 'Authentication challenge expired' }, 400);
  const { rpID, origin } = relyingParty(c.req.url);
  const result = await verifyAuthenticationResponse({
    response: body.response, expectedChallenge: challenge.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
    credential: { id: passkey.credential_id, publicKey: base64urlToBytes(passkey.public_key), counter: passkey.counter, transports: JSON.parse(passkey.transports) },
  });
  if (!result.verified) return c.json({ error: 'Passkey verification failed' }, 401);
  const sessionToken = randomBase64url(32);
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE passkeys SET counter = ? WHERE credential_id = ?').bind(result.authenticationInfo.newCounter, passkey.credential_id),
    c.env.DB.prepare('DELETE FROM auth_challenges WHERE id = ?').bind(challenge.id),
    c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(await sha256(sessionToken), body.userId, Math.floor(Date.now() / 1000) + DAY * 7),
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
  const user = await c.env.DB.prepare('SELECT username, display_name, public_encryption_key IS NOT NULL AS ready FROM users WHERE id = ?').bind(c.get('userId')).first();
  return c.json(user);
});

app.put('/api/key-bundle', auth, async (c) => {
  const body = await c.req.json<{ publicKey: string; wrappedPrivateKey: string }>();
  if (!body.publicKey?.startsWith('MI') || body.wrappedPrivateKey.length > 10000) return c.json({ error: 'Invalid key bundle' }, 400);
  await c.env.DB.prepare('UPDATE users SET public_encryption_key = ?, wrapped_private_key = ? WHERE id = ? AND public_encryption_key IS NULL')
    .bind(body.publicKey, body.wrappedPrivateKey, c.get('userId')).run();
  return c.json({ ok: true });
});

app.get('/api/key-bundle', auth, async (c) => {
  const bundle = await c.env.DB.prepare('SELECT wrapped_private_key FROM users WHERE id = ?').bind(c.get('userId')).first<{ wrapped_private_key: string }>();
  return c.json(bundle);
});

app.get('/api/statuses', auth, async (c) => {
  const rows = await c.env.DB.prepare('SELECT id, ciphertext, created_at FROM status_updates WHERE user_id = ? ORDER BY created_at DESC LIMIT 100').bind(c.get('userId')).all();
  return c.json(rows.results);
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
  title: z.string().min(1).max(160),
  status: z.enum(['in_progress', 'done', 'need_action']),
  tasks: z.array(z.object({ status: z.enum(['in_progress', 'done', 'need_action']), comment: z.string().min(1).max(2000), timestamp: z.string().datetime() })).max(100),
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
  if (request.method === 'initialize') return c.json({ jsonrpc: '2.0', id: request.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'notifywip', version: '0.1.0' } } });
  if (request.method === 'tools/list') return c.json({
    jsonrpc: '2.0',
    id: request.id,
    result: {
      tools: [{
        name: 'publish_status',
        description: 'Publish an encrypted AI work status and its chronological task updates',
        inputSchema: {
          type: 'object',
          properties: {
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
          },
          required: ['title', 'status', 'tasks'],
        },
      }],
    },
  });
  if (request.method === 'tools/call' && request.params?.name === 'publish_status') {
    if (!apiToken.public_encryption_key) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32002, message: 'Account encryption is not initialized' } });
    const parsed = statusSchema.safeParse(request.params.arguments);
    if (!parsed.success) return c.json({ jsonrpc: '2.0', id: request.id, error: { code: -32602, message: z.prettifyError(parsed.error) } });
    const envelope = await encryptStatus(apiToken.public_encryption_key, parsed.data);
    const id = crypto.randomUUID();
    await c.env.DB.batch([
      c.env.DB.prepare('INSERT INTO status_updates (id, user_id, token_id, ciphertext) VALUES (?, ?, ?, ?)').bind(id, apiToken.user_id, apiToken.id, JSON.stringify(envelope)),
      c.env.DB.prepare('UPDATE api_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').bind(apiToken.id),
    ]);
    return c.json({ jsonrpc: '2.0', id: request.id, result: { content: [{ type: 'text', text: `Status published: ${id}` }], structuredContent: { id } } });
  }
  return c.json({ jsonrpc: '2.0', id: request.id ?? null, error: { code: -32601, message: 'Method not found' } });
});

app.all('*', (c) => c.env.ASSETS.fetch(c.req.raw));

export default app;
