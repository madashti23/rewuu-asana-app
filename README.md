# Rewuu Feedback Forms for Asana

AI customer feedback software for Asana. Connect your Asana workspace with OAuth 2.0 to turn completed customer feedback conversations into Asana tasks. Each task keeps the questions and the customer's answers in their own words.

This repository is a small, zero-dependency Cloudflare Worker that implements the public OAuth 2.0 connection and the sync endpoint used by Rewuu Feedback Forms.

## What it does

1. A user connects their Asana account through OAuth 2.0.
2. The Worker stores the Asana connection, reads the user's workspaces and projects, and confirms the default project for new tasks.
3. When a Rewuu feedback conversation is completed, Rewuu calls the sync endpoint and the Worker creates an Asana task with the full conversation in the notes.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Returns `{ "ok": true, "service": "rewuu-asana-app" }`. |
| `GET` | `/` | Install page — describes the integration and how to install it, with a Connect to Asana button. |
| `GET` | `/oauth/start` | Sets a short-lived CSRF `state` cookie and redirects to Asana's authorize URL with `response_type=code`. |
| `GET` | `/oauth/callback` | Verifies `state`, exchanges the code at Asana's token endpoint using client credentials from Worker secrets, reads the user's workspaces and projects, stores the connection and shows a confirmation page. |
| `POST` | `/webhooks/rewuu` | Authenticated sync endpoint that creates an Asana task from a completed feedback conversation. |

## Configuration

Configuration lives in `wrangler.toml` and in Worker secrets. No credentials are stored in this repository.

Required secrets:

| Secret | Purpose |
| --- | --- |
| `ASANA_CLIENT_ID` | OAuth client ID from the Asana app. |
| `ASANA_CLIENT_SECRET` | OAuth client secret from the Asana app. |
| `REWUU_SYNC_SECRET` | Shared secret for `POST /webhooks/rewuu`. |

Optional plain variables:

| Variable | Purpose |
| --- | --- |
| `REDIRECT_URI` | The HTTPS callback URL registered with Asana. Defaults to `<worker-origin>/oauth/callback`. |

Set secrets with:

```sh
npx wrangler secret put ASANA_CLIENT_ID
npx wrangler secret put ASANA_CLIENT_SECRET
npx wrangler secret put REWUU_SYNC_SECRET
```

`POST /webhooks/rewuu` authenticates either with `Authorization: Bearer <REWUU_SYNC_SECRET>` or with an `X-Rewuu-Signature: sha256=<hex HMAC-SHA256 of the raw request body>` header. If `REWUU_SYNC_SECRET` is not configured, the endpoint rejects every request.

## Sync request

```json
{
  "connection_id": "default",
  "project_gid": "project gid (optional; defaults to the project saved at connect time)",
  "conversation": {
    "id": "conversation id",
    "form_name": "Customer feedback",
    "completed_at": "2026-12-20T10:00:00.000Z",
    "answers": [
      { "question": "What were you trying to do today?", "answer": "Set up a feedback form for my store." }
    ]
  }
}
```

The Worker looks up the connected Asana account, builds the task notes with the questions and answers, and creates the task with `POST https://app.asana.com/api/1.0/tasks`.

## Development

Requires Node 20 or newer.

```sh
npm test
npm run scan:wording
npx wrangler dev
npx wrangler deploy
```

## Links

- [Rewuu](https://rewuu.com)
- [Privacy](https://rewuu.com/privacy)
- [Terms](https://rewuu.com/terms)

## License

MIT — see [LICENSE](LICENSE).
