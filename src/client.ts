import './style.css';
import { base64urlToBytes, bytesToBase64url, normalizeBufferSource } from './crypto';
import { hasUnreadReports, shouldAutoArchive } from './archive-policy';
import { groupStatusesNewestFirst } from './status-order';
import type { EncryptedEnvelope, StatusPayload, WorkStatus } from './shared';
import { formatTime } from './time';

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
  return crypto.subtle.importKey('pkcs8', raw, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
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
    privateKey = await crypto.subtle.importKey('pkcs8', privateKeyData, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
    const publicKey = bytesToBase64url(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)));
    await request('/api/key-bundle', { method: 'PUT', body: JSON.stringify({ publicKey, wrappedPrivateKey: await wrapPrivateKey(pair.privateKey, wrappingKey) }) });
  }
  currentUser = me;
  if (privateKey) await storePrivateKey(me.id, privateKey);
};

const signal = (status: WorkStatus = 'in_progress') => `<span class="signal ${status}" aria-hidden="true"><i></i><i></i><i></i></span>`;
const archiveIcon = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16v13H4zM3 3h18v4H3zm6 8h6"/></svg>';
const label: Record<WorkStatus, string> = { in_progress: '進行中', done: '完了', need_action: '対応が必要' };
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

const shell = (page: 'statuses' | 'tokens' | 'passkeys', body: string) => `<div class="shell"><aside class="sidebar">${wordmark()}<nav class="nav"><button class="${page === 'statuses' ? 'active' : ''}" data-page="statuses">稼働状況</button><button class="${page === 'tokens' ? 'active' : ''}" data-page="tokens">MCP接続</button><button class="${page === 'passkeys' ? 'active' : ''}" data-page="passkeys">Passkey</button></nav><div class="account"><strong>${escapeHtml(currentUser?.display_name ?? '')}</strong><span>Passkeyで保護</span></div></aside><main class="content">${body}</main></div>`;

const bindNavigation = () => document.querySelectorAll<HTMLButtonElement>('[data-page]').forEach((button) => button.onclick = () => button.dataset.page === 'tokens' ? renderTokens() : button.dataset.page === 'passkeys' ? renderPasskeys() : renderDashboard());

let notificationPoll: number | undefined;
let activePage: 'statuses' | 'tokens' | 'passkeys' = 'statuses';
let dashboardRenderId = 0;
const stopNotificationPolling = () => {
  if (notificationPoll !== undefined) window.clearInterval(notificationPoll);
  notificationPoll = undefined;
};

const renderDashboard = async () => {
  activePage = 'statuses';
  const renderId = ++dashboardRenderId;
  const rows = await request<Array<{ id: string; agent_id: string; agent_name: string; agent_url: string | null; ciphertext: string; created_at: string; read_at: number | null }>>('/api/statuses');
  const decrypted = await Promise.all(rows.map(async (row) => ({ ...row, payload: await decryptStatus(JSON.parse(row.ciphertext)) })));
  if (activePage !== 'statuses' || renderId !== dashboardRenderId) return;
  const grouped = groupStatusesNewestFirst(decrypted);
  const archiveCandidates = [...grouped.entries()]
    .filter(([, reports]) => shouldAutoArchive(reports))
    .map(([agentId]) => agentId);
  const { archivedAgentIds } = await request<{ archivedAgentIds: string[] }>('/api/agents/archive-stale', { method: 'POST', body: JSON.stringify({ agentIds: archiveCandidates }) });
  if (activePage !== 'statuses' || renderId !== dashboardRenderId) return;
  if (archivedAgentIds.length) {
    archivedAgentIds.forEach((agentId) => grouped.delete(agentId));
  }
  const readAgentIds = [...grouped.entries()]
    .filter(([, reports]) => !hasUnreadReports(reports))
    .map(([agentId]) => agentId);
  const allAgentIds = [...grouped.keys()];
  const tableRows = [...grouped.entries()].map(([agentId, reports]) => {
    const latest = reports[0]!;
    const isUnread = hasUnreadReports(reports);
    const details = reports.map((item) => {
      const distinctTitle = item.payload.title.trim() !== item.agent_name.trim();
      const links = item.payload.links?.length ? `<div class="agent-event-links">${item.payload.links.map((link) => `<a href="${escapeHtml(link.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.label)}</a>`).join('')}</div>` : '';
      return `<article class="agent-event"><header>${distinctTitle ? `<strong>${escapeHtml(item.payload.title)}</strong>` : ''}<time>${formatTime(item.created_at)}</time></header><div class="agent-event-tasks">${item.payload.tasks.map((task) => `<p>${escapeHtml(task.comment)}</p>`).join('')}</div>${links}</article>`;
    }).join('');
    const agentName = latest.agent_url ? `<a class="agent-link" href="${escapeHtml(latest.agent_url)}" target="_blank" rel="noopener noreferrer" data-agent-link>${escapeHtml(latest.agent_name)}<span aria-hidden="true">↗</span></a>` : `<strong>${escapeHtml(latest.agent_name)}</strong>`;
    return `<details class="agent-row${isUnread ? ' is-unread' : ''}" data-agent-id="${agentId}"><summary><span class="agent-main">${signal(latest.payload.status)}<span>${agentName}<small>${escapeHtml(latest.payload.title)}</small></span></span><span class="status-label" data-status="${latest.payload.status}">${label[latest.payload.status]}</span><time>${formatTime(latest.created_at)}</time><span class="agent-count">${reports.length}件</span><span class="row-actions"><button class="archive-button" data-archive-agent="${agentId}" aria-label="${escapeHtml(latest.agent_name)}をアーカイブ" title="アーカイブ">${archiveIcon}</button></span></summary><div class="agent-timeline">${details}</div></details>`;
  }).join('');
  const body = `<header class="page-head"><div><div class="page-title-row"><h1>稼働状況</h1>${grouped.size ? `<span class="status-count">${grouped.size} agents</span>` : ''}</div><p>エージェントごとに、最新の報告と履歴を表示しています</p></div><div class="page-actions">${readAgentIds.length ? '<button class="secondary" id="archive-read">既読をアーカイブ</button>' : ''}${allAgentIds.length ? '<button class="secondary" id="read-and-archive-all">すべてを既読にしてアーカイブ</button>' : ''}<button class="secondary" id="logout">ログアウト</button></div></header>${tableRows ? `<section class="agent-table"><div class="agent-table-head"><span>エージェント</span><span>状態</span><span>更新</span><span>通知</span><span></span></div>${tableRows}</section>` : `<section class="empty"><div>${signal()}<h2>まだ報告はありません</h2></div></section>`}`;
  app.innerHTML = shell('statuses', body); bindNavigation();
  document.querySelectorAll<HTMLAnchorElement>('[data-agent-link]').forEach((link) => link.onclick = (event) => event.stopPropagation());
  document.querySelectorAll<HTMLButtonElement>('[data-archive-agent]').forEach((button) => button.onclick = async (event) => { event.preventDefault(); event.stopPropagation(); await request(`/api/agents/${button.dataset.archiveAgent}/archive`, { method: 'PATCH' }); await renderDashboard(); });
  const archiveReadButton = document.querySelector<HTMLButtonElement>('#archive-read');
  if (archiveReadButton) archiveReadButton.onclick = async () => {
    archiveReadButton.disabled = true;
    try {
      await request('/api/agents/archive', { method: 'PATCH', body: JSON.stringify({ agentIds: readAgentIds }) });
      await renderDashboard();
    } catch (cause) {
      archiveReadButton.disabled = false;
      throw cause;
    }
  };
  const readAndArchiveAllButton = document.querySelector<HTMLButtonElement>('#read-and-archive-all');
  if (readAndArchiveAllButton) readAndArchiveAllButton.onclick = async () => {
    readAndArchiveAllButton.disabled = true;
    try {
      await request('/api/agents/read-and-archive', { method: 'PATCH', body: JSON.stringify({ agentIds: allAgentIds }) });
      await renderDashboard();
    } catch (cause) {
      readAndArchiveAllButton.disabled = false;
      throw cause;
    }
  };
  document.querySelectorAll<HTMLDetailsElement>('[data-agent-id]').forEach((element) => element.ontoggle = async () => {
    if (!element.open || !element.classList.contains('is-unread')) return;
    const statusIds = grouped.get(element.dataset.agentId ?? '')?.filter((report) => report.read_at === null).map((report) => report.id) ?? [];
    if (!statusIds.length) return;
    await request('/api/statuses/read', { method: 'PATCH', body: JSON.stringify({ statusIds }) });
    grouped.get(element.dataset.agentId ?? '')?.forEach((report) => { if (statusIds.includes(report.id)) report.read_at = Math.floor(Date.now() / 1000); });
    element.classList.remove('is-unread');
  });
  if (notificationPoll === undefined) notificationPoll = window.setInterval(() => {
    if (activePage === 'statuses') void renderDashboard().catch(console.error);
  }, 60_000);
  document.querySelector<HTMLButtonElement>('#logout')!.onclick = async () => {
    stopNotificationPolling();
    if (currentUser) await removeStoredPrivateKey(currentUser.id);
    await request('/api/auth/logout', { method: 'POST' });
    privateKey = null; currentUser = null; renderAuth();
  };
};

const renderTokens = async () => {
  activePage = 'tokens';
  dashboardRenderId++;
  stopNotificationPolling();
  const tokens = await request<Array<{ id: string; name: string; prefix: string; last_used_at: string | null; created_at: string }>>('/api/tokens');
  const body = `<header class="page-head"><div><h1>MCP接続</h1><p>AIが暗号化された報告を送るための接続情報</p></div></header><section class="panel"><h2>APIトークンを作成</h2><p>トークンは作成時に一度だけ表示されます。MCPクライアントのAuthorization Bearerとして設定してください。</p><form id="token-form" class="token-row"><input name="name" placeholder="例: coding-agent" aria-label="トークン名" required maxlength="60" /><button class="secondary">作成</button></form><div id="token-result"></div><div class="token-list">${tokens.map((token) => `<div class="token-item"><span>${escapeHtml(token.name)}</span><code>${token.prefix}…</code></div>`).join('')}</div></section>`;
  app.innerHTML = shell('tokens', body); bindNavigation();
  document.querySelector<HTMLFormElement>('#token-form')!.onsubmit = async (event) => { event.preventDefault(); const name = String(new FormData(event.currentTarget as HTMLFormElement).get('name')); const result = await request<{ token: string }>('/api/tokens', { method: 'POST', body: JSON.stringify({ name }) }); document.querySelector('#token-result')!.innerHTML = `<div class="token-result"><strong>保存してください</strong><br>${result.token}<br><br>MCP URL: ${location.origin}/mcp</div>`; };
};

const renderPasskeys = async () => {
  activePage = 'passkeys';
  dashboardRenderId++;
  stopNotificationPolling();
  const passkeys = await request<Array<{ id: string; name: string; created_at: string; current: number }>>('/api/passkeys');
  const items = passkeys.map((passkey) => `<div class="token-item"><span><strong>${escapeHtml(passkey.name || 'Passkey')}</strong><small>${formatTime(passkey.created_at)}${passkey.current ? ' · この端末で使用中' : ''}</small></span></div>`).join('');
  const body = `<header class="page-head"><div><h1>Passkey</h1><p>同じ暗号化データを開けるPasskeyを管理します</p></div></header><section class="panel"><h2>登録済みPasskey</h2><div class="token-list">${items}</div><button class="secondary" id="create-invite">招待URLを作成</button><div id="invite-result"></div></section>`;
  app.innerHTML = shell('passkeys', body); bindNavigation();
  document.querySelector<HTMLButtonElement>('#create-invite')!.onclick = async () => {
    if (!privateKey) return;
    try {
      const rawPrivateKey = await crypto.subtle.exportKey('pkcs8', privateKey);
      const secret = crypto.getRandomValues(new Uint8Array(32));
      const inviteKey = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, inviteKey, rawPrivateKey);
      const encryptedPrivateKey = JSON.stringify({ iv: bytesToBase64url(iv), ciphertext: bytesToBase64url(new Uint8Array(ciphertext)) });
      const invitation = await request<{ token: string }>('/api/passkey-invitations', { method: 'POST', body: JSON.stringify({ encryptedPrivateKey }) });
      const url = `${location.origin}/#invite=${invitation.token}.${bytesToBase64url(secret)}`;
      document.querySelector('#invite-result')!.innerHTML = `<div class="token-result"><strong>15分間・1回だけ有効</strong><br>${escapeHtml(url)}</div>`;
    } catch {
      document.querySelector('#invite-result')!.innerHTML = '<div class="error">鍵の移行にはPasskeyでの再ログインが必要です。一度ログアウトしてログインし直してください。</div>';
    }
  };
};

const renderInvitation = (token: string, secret: string, error = '') => {
  app.innerHTML = `<main class="auth-side invite-page"><div class="auth-card">${wordmark()}<h2>Passkeyを追加</h2><p>このPasskeyでも同じ稼働状況を復号できるようにします</p><form id="invite-form"><div class="field"><label for="passkey-name">Passkey名</label><input id="passkey-name" name="name" required maxlength="80" placeholder="例: 仕事用Mac" /></div><button class="primary">Passkeyを登録</button></form>${error ? `<div class="error">${escapeHtml(error)}</div>` : ''}<div class="privacy-note">招待URLは15分間・1回だけ有効です</div></div></main>`;
  document.querySelector<HTMLFormElement>('#invite-form')!.onsubmit = async (event) => {
    event.preventDefault();
    const name = String(new FormData(event.currentTarget as HTMLFormElement).get('name'));
    try {
      const { options } = await request<{ options: Record<string, unknown> }>('/api/passkey-invitations/options', { method: 'POST', body: JSON.stringify({ token, name }) });
      const credential = await navigator.credentials.create({ publicKey: publicKeyOptions(options, 'create') as PublicKeyCredentialCreationOptions }) as PublicKeyCredential;
      const prf = (credential.getClientExtensionResults() as AuthenticationExtensionsClientOutputs & { prf?: { results?: { first?: unknown } } }).prf?.results?.first;
      if (!prf) throw new Error('このPasskeyはPRF暗号化に対応していません');
      const verified = await request<{ credentialId: string; encryptedPrivateKey: string }>('/api/passkey-invitations/verify', { method: 'POST', body: JSON.stringify({ token, name, response: serializeCredential(credential) }) });
      const packageData = JSON.parse(verified.encryptedPrivateKey) as { iv: string; ciphertext: string };
      const inviteKey = await crypto.subtle.importKey('raw', base64urlToBytes(secret), 'AES-GCM', false, ['decrypt']);
      const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: base64urlToBytes(packageData.iv) }, inviteKey, base64urlToBytes(packageData.ciphertext));
      const transferredKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
      const wrappedPrivateKey = await wrapPrivateKey(transferredKey, await deriveWrappingKey(prf));
      await request('/api/passkey-invitations/complete', { method: 'POST', body: JSON.stringify({ token, credentialId: verified.credentialId, wrappedPrivateKey }) });
      history.replaceState(null, '', '/');
      await login(); await renderDashboard();
    } catch (cause) { renderInvitation(token, secret, cause instanceof Error ? cause.message : '登録できませんでした'); }
  };
};

const escapeHtml = (value: string) => value.replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[character]!);

const boot = async () => {
  app.innerHTML = '<div class="loading">暗号化された状況を確認しています</div>';
  const invite = location.hash.match(/^#invite=([^.]+)\.(.+)$/);
  if (invite) { renderInvitation(invite[1]!, invite[2]!); return; }
  try {
    currentUser = await request<CurrentUser>('/api/me');
    privateKey = await storedPrivateKey(currentUser.id);
    if (privateKey) await renderDashboard();
    else renderAuth('login');
  } catch { renderAuth(); }
};
void boot();
