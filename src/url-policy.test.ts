import { describe, expect, it } from 'vitest';
import { isSafeExternalUrl } from './url-policy';

describe('isSafeExternalUrl', () => {
  it.each(['https://example.com/tasks/123', 'http://localhost:3000/agent'])('accepts an HTTP(S) URL: %s', (url) => {
    expect(isSafeExternalUrl(url)).toBe(true);
  });

  it.each(['javascript:alert(1)', 'data:text/html,test', '/relative', 'not a url'])('rejects an unsafe URL: %s', (url) => {
    expect(isSafeExternalUrl(url)).toBe(false);
  });
});
