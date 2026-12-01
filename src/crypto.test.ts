import { describe, expect, it } from 'vitest';
import { base64urlToBytes, bytesToBase64url, sha256 } from './crypto';

describe('crypto encoding', () => {
  it('round trips binary data through base64url', () => {
    const bytes = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
    expect(base64urlToBytes(bytesToBase64url(bytes))).toEqual(bytes);
  });

  it('creates a stable URL-safe token hash', async () => {
    const hash = await sha256('notifywip-token');
    expect(hash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await sha256('notifywip-token')).toBe(hash);
  });
});
