import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist', '.wrangler'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { languageOptions: { globals: { crypto: 'readonly', document: 'readonly', window: 'readonly', navigator: 'readonly', location: 'readonly', fetch: 'readonly', HTMLElement: 'readonly', HTMLButtonElement: 'readonly', HTMLInputElement: 'readonly', PublicKeyCredential: 'readonly', localStorage: 'readonly', alert: 'readonly', setTimeout: 'readonly', FormData: 'readonly', TextEncoder: 'readonly', TextDecoder: 'readonly', CustomEvent: 'readonly', Event: 'readonly' } } },
);
