import { describe, expect, it } from 'vitest';
import { base64urlToBytes, bytesToBase64url, normalizeBufferSource, sha256 } from './crypto';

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

  it('normalizes the plain byte arrays returned by 1Password PRF', () => {
    expect(normalizeBufferSource([0, 1, 127, 128, 255])).toEqual(new Uint8Array([0, 1, 127, 128, 255]));
  });

  it('copies standard PRF BufferSource values', () => {
    const source = new Uint8Array([4, 8, 15, 16, 23, 42]);
    expect(normalizeBufferSource(source.buffer)).toEqual(source);
    expect(normalizeBufferSource(source.subarray(2, 5))).toEqual(new Uint8Array([15, 16, 23]));
  });

  it('rejects malformed PRF output', () => {
    expect(() => normalizeBufferSource([1, -1, 300])).toThrow('unsupported PRF value format');
    expect(() => normalizeBufferSource({})).toThrow('unsupported PRF value format');
  });
});
