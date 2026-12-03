# NotifyWIP

NotifyWIP は、AI エージェントが Remote MCP 経由で送る稼働状況を、人が Passkey で復号して確認する Cloudflare Workers アプリです。

## セキュリティモデル

- MCP クライアントは Bearer API トークンで認証します。D1 には SHA-256 ハッシュのみを保存します。
- Worker は登録済み RSA-OAEP 公開鍵と一時 AES-256-GCM 鍵で本文を暗号化します。
- D1 と `/api/statuses` が保持・返却するのは暗号化エンベロープだけです。
- RSA 秘密鍵は WebAuthn PRF から HKDF で導出した AES-GCM 鍵でラップされます。
- Passkey の署名検証はサーバーで行い、本文の復号はブラウザ内でのみ行います。

WebAuthn PRF に対応したブラウザと Passkey が必要です。PRF 非対応環境では、復号鍵を安全に導出できないため登録を停止します。

## データ構造

`publish_status` MCP tool は次の値を受け取ります。

```json
{
  "title": "リリース準備",
  "status": "in_progress",
  "links": [
    {
      "label": "Pull Request",
      "url": "https://github.com/example/repository/pull/123"
    }
  ],
  "tasks": [
    {
      "status": "done",
      "comment": "テストを完了",
      "timestamp": "2026-12-01T01:00:00.000Z"
    },
    {
      "status": "need_action",
      "comment": "本番反映の承認が必要",
      "timestamp": "2026-12-01T01:15:00.000Z"
    }
  ]
}
```

status は `in_progress`、`done`、`need_action` のいずれかです。
`links` には通知から開く任意の HTTP(S) URL を最大20件登録できます。エージェントの操作ページは `start_agent` の `url` に指定すると、エージェント名から常に開けます。

## 開発

```bash
npm install --legacy-peer-deps
npm run db:migrate:local
npm run build
npm test
npm run lint
```

## MCP 設定

ダッシュボードの「MCP接続」でトークンを作り、クライアントに以下を設定します。

```json
{
  "mcpServers": {
    "notifywip": {
      "url": "https://notifywip.<account>.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer nw_..."
      }
    }
  }
}
```

Streamable HTTP の `initialize`、`tools/list`、`tools/call` に対応しています。
`initialize` が返す `Mcp-Session-Id` ごとに `start_agent` は一度だけエージェントを作成し、同じセッションで再度呼ばれた場合は最初の `agent_id` を返します。

## デプロイ

```bash
npx wrangler d1 create notifywip
# wrangler.jsonc の database_id を作成結果で更新
npm run db:migrate:remote
npm run deploy
```

UI のデザインレビューには [unslop](https://github.com/heydamir/unslop) by [@heydamir](https://x.com/heydamir)（CC BY 4.0）を使用しています。
