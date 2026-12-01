import './style.css';
import { base64urlToBytes, bytesToBase64url, normalizeBufferSource } from './crypto';
import type { EncryptedEnvelope, StatusPayload, WorkStatus } from './shared';

const app = document.querySelector<HTMLDivElement>('#app')!;
let privateKey: CryptoKey | null = null;
type CurrentUser = { id: string; username: string; display_name: string; ready: number };
let currentUser: CurrentUser | null = null;

const keyStore = (): Promise<IDBDatabase> => new Promise((resolve, reject) => {
  const request = indexedDB.open('notifywip', 1);
  request.onupgradeneeded = () => request.result.createObjectStore('keys');
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

const storedPrivateKey = async (userId: string): Promise<CryptoKey | null> => {
  const database = await keyStore();
  return new Promise((resolve, reject) => {
    const request = database.transaction('keys').objectStore('keys').get(userId);
    request.onsuccess = () => resolve(request.result instanceof CryptoKey ? request.result : null);
    request.onerror = () => reject(request.error);
  });
};

const storePrivateKey = async (userId: string, key: CryptoKey): Promise<void> => {
  const database = await keyStore();
  await new Promise<void>((resolve, reject) => {
    const request = database.transaction('keys', 'readwrite').objectStore('keys').put(key, userId);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
};

const removeStoredPrivateKey = async (userId: string): Promise<void> => {
  const database = await keyStore();
  await new Promise<void>((resolve, reject) => {
    const request = database.transaction('keys', 'readwrite').objectStore('keys').delete(userId);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
};

class ApiError extends Error {
  constructor(message: string, readonly code?: string) { super(message); }
}

const request = async <T>(url: string, init?: RequestInit): Promise<T> => {
  const response = await fetch(url, { ...init, headers: { 'content-type': 'application/json', ...init?.headers } });
  const data = await response.json() as T & { error?: string; code?: string };
  if (!response.ok) throw new ApiError(data.error ?? 'Request failed', data.code);
  return data;
};

const publicKeyOptions = (options: Record<string, unknown>, mode: 'create' | 'get'): PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions => {
  // WebAuthn JSON transports binary fields as base64url and requires a mutable conversion shape.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const converted = structuredClone(options) as Record<string, any>;
  converted.challenge = base64urlToBytes(converted.challenge);
  if (converted.extensions?.prf?.eval?.first) converted.extensions.prf.eval.first = base64urlToBytes(converted.extensions.prf.eval.first);
  if (mode === 'create') {
    converted.user.id = base64urlToBytes(converted.user.id);
    converted.excludeCredentials = converted.excludeCredentials?.map((item: Record<string, unknown>) => ({ ...item, id: base64urlToBytes(item.id as string) }));
  } else {
    converted.allowCredentials = converted.allowCredentials?.map((item: Record<string, unknown>) => ({ ...item, id: base64urlToBytes(item.id as string) }));
  }
  return converted as PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions;
};

const serializeCredential = (credential: PublicKeyCredential) => {
  const response = credential.response;
  const rawId = bytesToBase64url(new Uint8Array(credential.rawId));
  const base = { id: rawId, rawId, type: credential.type, clientExtensionResults: credential.getClientExtensionResults() };
  if (response instanceof AuthenticatorAttestationResponse) return { ...base, response: { clientDataJSON: bytesToBase64url(new Uint8Array(response.clientDataJSON)), attestationObject: bytesToBase64url(new Uint8Array(response.attestationObject)), transports: response.getTransports() } };
  const assertion = response as AuthenticatorAssertionResponse;
  return { ...base, response: { clientDataJSON: bytesToBase64url(new Uint8Array(assertion.clientDataJSON)), authenticatorData: bytesToBase64url(new Uint8Array(assertion.authenticatorData)), signature: bytesToBase64url(new Uint8Array(assertion.signature)), userHandle: assertion.userHandle ? bytesToBase64url(new Uint8Array(assertion.userHandle)) : undefined } };
};

const deriveWrappingKey = async (prfOutput: unknown): Promise<CryptoKey> => {
  const material = await crypto.subtle.importKey('raw', normalizeBufferSource(prfOutput), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('notifywip private key v1') }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
};

const wrapPrivateKey = async (key: CryptoKey, wrappingKey: CryptoKey): Promise<string> => {
  const raw = await crypto.subtle.exportKey('pkcs8', key);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, raw);
  return JSON.stringify({ v: 1, iv: bytesToBase64url(iv), ciphertext: bytesToBase64url(new Uint8Array(ciphertext)) });
};

const unwrapPrivateKey = async (bundle: string, wrappingKey: CryptoKey): Promise<CryptoKey> => {
  const parsed = JSON.parse(bundle) as { iv: string; ciphertext: string };
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: base64urlToBytes(parsed.iv) }, wrappingKey, base64urlToBytes(parsed.ciphertext));
  return crypto.subtle.importKey('pkcs8', raw, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
};

const login = async (): Promise<void> => {
  const { authId, options } = await request<{ authId: string; options: Record<string, unknown> }>('/api/auth/login/options', { method: 'POST' });
  const credential = await navigator.credentials.get({ publicKey: publicKeyOptions(options, 'get') as PublicKeyCredentialRequestOptions }) as PublicKeyCredential | null;
  if (!credential) throw new Error('Passkey authentication was cancelled');
  const extensions = credential.getClientExtensionResults() as AuthenticationExtensionsClientOutputs & { prf?: { results?: { first?: unknown } } };
  const prf = extensions.prf?.results?.first;
  if (!prf) throw new Error('This passkey or browser does not support secure PRF key derivation');
  const serializedCredential = serializeCredential(credential);
  try {
    await request('/api/auth/login/verify', { method: 'POST', body: JSON.stringify({ authId, response: serializedCredential }) });
  } catch (cause) {
    const passkeySignals = PublicKeyCredential as typeof PublicKeyCredential & {
      signalUnknownCredential?: (options: { rpId: string; credentialId: string }) => Promise<void>;
    };
    if (cause instanceof ApiError && cause.code === 'credential_not_found' && passkeySignals.signalUnknownCredential) {
      await passkeySignals.signalUnknownCredential({ rpId: location.hostname, credentialId: serializedCredential.id }).catch(() => undefined);
    }
    throw cause;
  }
  const wrappingKey = await deriveWrappingKey(prf);
  const me = await request<CurrentUser>('/api/me');
  if (me.ready) {
    const bundle = await request<{ wrapped_private_key: string }>('/api/key-bundle');
    privateKey = await unwrapPrivateKey(bundle.wrapped_private_key, wrappingKey);
  } else {
    const pair = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const privateKeyData = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
    privateKey = await crypto.subtle.importKey('pkcs8', privateKeyData, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const publicKey = bytesToBase64url(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)));
    await request('/api/key-bundle', { method: 'PUT', body: JSON.stringify({ publicKey, wrappedPrivateKey: await wrapPrivateKey(pair.privateKey, wrappingKey) }) });
  }
  currentUser = me;
  if (privateKey) await storePrivateKey(me.id, privateKey);
};

const signal = (status: WorkStatus = 'in_progress') => `<span class="signal ${status}" aria-hidden="true"><i></i><i></i><i></i></span>`;
const label: Record<WorkStatus, string> = { in_progress: '進行中', done: '完了', need_action: '対応が必要' };
const formatTime = (value: string) => new Intl.DateTimeFormat('ja-JP', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));

const decryptStatus = async (envelope: EncryptedEnvelope): Promise<StatusPayload> => {
  if (!privateKey) throw new Error('Decryption key is not available');
  const rawAes = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, base64urlToBytes(envelope.wrappedKey));
  const aesKey = await crypto.subtle.importKey('raw', rawAes, 'AES-GCM', false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: base64urlToBytes(envelope.iv) }, aesKey, base64urlToBytes(envelope.ciphertext));
  return JSON.parse(new TextDecoder().decode(plaintext));
};

const wordmark = () => `<div class="wordmark"><span class="mark" aria-hidden="true"><i></i><i></i><i></i></span>NotifyWIP</div>`;

const renderAuth = (mode: 'login' | 'register' = 'login', error = '') => {
  app.innerHTML = `<main class="landing"><section class="hero">${wordmark()}<div class="hero-copy"><h1>AIの作業を、静かに見守る</h1><p>作業の現在地、完了したこと、あなたの判断が必要なこと。AIから届く報告を、Passkeyで開く運用画面です。</p></div><div class="signal-preview">${signal('in_progress')}${signal('done')}${signal('need_action')}<span>暗号化されたまま届き、あなたの端末でだけ開きます</span></div></section><section class="auth-side"><div class="auth-card"><h2>${mode === 'login' ? '状況を確認' : '最初のPasskeyを登録'}</h2><p>${mode === 'login' ? '使用するPasskeyを選ぶと、暗号化された報告をこの端末で復号します' : 'Passkeyの選択画面で見分けるための表示名を決めます'}</p><div class="tabs"><button class="tab ${mode === 'login' ? 'active' : ''}" data-mode="login">ログイン</button><button class="tab ${mode === 'register' ? 'active' : ''}" data-mode="register">新規登録</button></div><form id="auth-form">${mode === 'register' ? '<div class="field"><label for="displayName">表示名</label><input id="displayName" name="displayName" autocomplete="name" required /></div>' : ''}<button class="primary" type="submit">${mode === 'login' ? 'Passkeyを選ぶ' : 'Passkeyを登録'}</button></form>${error ? `<div class="error" role="alert">${error}</div>` : ''}<div class="privacy-note">サーバーには復号鍵を保存しません。WebAuthn PRFに対応したPasskeyとブラウザが必要です。</div></div></section></main>`;
  document.querySelectorAll<HTMLButtonElement>('[data-mode]').forEach((button) => button.onclick = () => renderAuth(button.dataset.mode as 'login' | 'register'));
  document.querySelector<HTMLFormElement>('#auth-form')!.onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget as HTMLFormElement);
    let pendingRegistrationUserId: string | null = null;
    try {
      if (!window.PublicKeyCredential) throw new Error('This browser does not support Passkeys');
      if (mode === 'register') {
        const displayName = String(form.get('displayName'));
        const { userId, options } = await request<{ userId: string; options: Record<string, unknown> }>('/api/auth/register/options', { method: 'POST', body: JSON.stringify({ displayName }) });
        pendingRegistrationUserId = userId;
        const credential = await navigator.credentials.create({ publicKey: publicKeyOptions(options, 'create') as PublicKeyCredentialCreationOptions }) as PublicKeyCredential | null;
        if (!credential) throw new Error('Passkey registration was cancelled');
        const extensions = credential.getClientExtensionResults() as AuthenticationExtensionsClientOutputs & { prf?: { enabled?: boolean; results?: { first?: unknown } } };
        if (!extensions.prf?.enabled && !extensions.prf?.results?.first) throw new Error('The selected Passkey did not provide the encryption key required by NotifyWIP. In 1Password, update the browser extension and desktop app, then create a new Passkey.');
        await request('/api/auth/register/verify', { method: 'POST', body: JSON.stringify({ userId, response: serializeCredential(credential) }) });
        pendingRegistrationUserId = null;
      }
      await login();
      await renderDashboard();
    } catch (cause) {
      if (pendingRegistrationUserId) {
        await fetch('/api/auth/register/cancel', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ userId: pendingRegistrationUserId }) }).catch(() => undefined);
      }
      renderAuth(mode, cause instanceof Error ? cause.message : 'Authentication failed');
    }
  };
};

const shell = (page: 'statuses' | 'tokens', body: string) => `<div class="shell"><aside class="sidebar">${wordmark()}<nav class="nav"><button class="${page === 'statuses' ? 'active' : ''}" data-page="statuses">稼働状況</button><button class="${page === 'tokens' ? 'active' : ''}" data-page="tokens">MCP接続</button></nav><div class="account"><strong>${escapeHtml(currentUser?.display_name ?? '')}</strong><span>Passkeyで保護</span></div></aside><main class="content">${body}</main></div>`;

const bindNavigation = () => document.querySelectorAll<HTMLButtonElement>('[data-page]').forEach((button) => button.onclick = () => button.dataset.page === 'tokens' ? renderTokens() : renderDashboard());

const renderDashboard = async () => {
  const rows = await request<Array<{ id: string; ciphertext: string; created_at: string }>>('/api/statuses');
  const decrypted = await Promise.all(rows.map(async (row) => ({ ...row, payload: await decryptStatus(JSON.parse(row.ciphertext)) })));
  const cards = decrypted.map(({ id, created_at, payload }) => {
    const latestTask = payload.tasks.at(-1);
    const taskRow = (task: StatusPayload['tasks'][number]) => `<div class="task" data-status="${task.status}"><p>${escapeHtml(task.comment)}</p><time>${label[task.status]} · ${formatTime(task.timestamp)}</time></div>`;
    const history = payload.tasks.length > 1
      ? `<details class="task-history"><summary>履歴 ${payload.tasks.length}件</summary><div class="timeline">${payload.tasks.map(taskRow).join('')}</div></details>`
      : '';
    return `<article class="status-card" data-id="${id}"><header class="status-top"><div class="status-heading">${signal(payload.status)}<div><h2>${escapeHtml(payload.title)}</h2><time>${formatTime(created_at)}</time></div></div><span class="status-label" data-status="${payload.status}">${label[payload.status]}</span></header>${latestTask ? `<div class="latest-task">${taskRow(latestTask)}</div>` : '<p class="no-tasks">タスク更新はまだありません</p>'}${history}</article>`;
  }).join('');
  const body = `<header class="page-head"><div><div class="page-title-row"><h1>稼働状況</h1>${decrypted.length ? `<span class="status-count">${decrypted.length}件</span>` : ''}</div><p>AIから届いた報告を、新しい順に表示しています</p></div><button class="secondary" id="logout">ログアウト</button></header>${cards ? `<section class="status-list">${cards}</section>` : `<section class="empty"> <div><div>${signal()}</div><h2>まだ報告はありません</h2><p>MCP接続を作成し、AIから最初の稼働状況を送信するとここに表示されます</p></div></section>`}`;
  app.innerHTML = shell('statuses', body); bindNavigation();
  document.querySelector<HTMLButtonElement>('#logout')!.onclick = async () => {
    if (currentUser) await removeStoredPrivateKey(currentUser.id);
    await request('/api/auth/logout', { method: 'POST' });
    privateKey = null; currentUser = null; renderAuth();
  };
};

const renderTokens = async () => {
  const tokens = await request<Array<{ id: string; name: string; prefix: string; last_used_at: string | null; created_at: string }>>('/api/tokens');
  const body = `<header class="page-head"><div><h1>MCP接続</h1><p>AIが暗号化された報告を送るための接続情報</p></div></header><section class="panel"><h2>APIトークンを作成</h2><p>トークンは作成時に一度だけ表示されます。MCPクライアントのAuthorization Bearerとして設定してください。</p><form id="token-form" class="token-row"><input name="name" placeholder="例: coding-agent" aria-label="トークン名" required maxlength="60" /><button class="secondary">作成</button></form><div id="token-result"></div><div class="token-list">${tokens.map((token) => `<div class="token-item"><span>${escapeHtml(token.name)}</span><code>${token.prefix}…</code></div>`).join('')}</div></section>`;
  app.innerHTML = shell('tokens', body); bindNavigation();
  document.querySelector<HTMLFormElement>('#token-form')!.onsubmit = async (event) => { event.preventDefault(); const name = String(new FormData(event.currentTarget as HTMLFormElement).get('name')); const result = await request<{ token: string }>('/api/tokens', { method: 'POST', body: JSON.stringify({ name }) }); document.querySelector('#token-result')!.innerHTML = `<div class="token-result"><strong>保存してください</strong><br>${result.token}<br><br>MCP URL: ${location.origin}/mcp</div>`; };
};

const escapeHtml = (value: string) => value.replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[character]!);

const boot = async () => {
  app.innerHTML = '<div class="loading">暗号化された状況を確認しています</div>';
  try {
    currentUser = await request<CurrentUser>('/api/me');
    privateKey = await storedPrivateKey(currentUser.id);
    if (privateKey) await renderDashboard();
    else renderAuth('login');
  } catch { renderAuth(); }
};
void boot();
