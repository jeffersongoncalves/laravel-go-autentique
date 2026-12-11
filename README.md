![Laravel Go Autentique](banners/laravel-go-autentique.png)

# Laravel Go Autentique

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-autentique?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-autentique/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-autentique/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-autentique/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-autentique?style=flat-square)](LICENSE.md)

[Autentique](https://www.autentique.com.br) (Brazilian e-signature) GraphQL client for [Laravel for Go](https://laravel.com/go). It covers:

- the account
- documents, including the multipart upload that creates them
- signers and signing links
- folders
- webhook signature verification and event parsing
- documents and signatures stored in the database, with queued jobs and a webhook route that keep them up to date

The client is built on the framework's HTTP client, so `httpclienttest` fakes work in your tests.

Go port of [jeffersongoncalves/laravel-autentique](https://github.com/jeffersongoncalves/laravel-autentique).

> Laravel for Go is in beta (0.x). This package follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-autentique
```

```go
import autentique "github.com/jeffersongoncalves/laravel-go-autentique"

laravel.Options{
	Packages: []laravel.Package{autentique.New()},
}
```

## Configuration

| Env | Default |
|---|---|
| `AUTENTIQUE_TOKEN` | none (bearer token) |
| `AUTENTIQUE_URL` | `https://api.autentique.com.br/v2/graphql` |
| `AUTENTIQUE_SANDBOX` | `false` (create sandbox documents and list them) |
| `AUTENTIQUE_WEBHOOK_SECRET` | none (for `VerifyWebhook`; also turns the webhook route on) |
| `AUTENTIQUE_WEBHOOK_PATH` | `autentique/webhook` (empty: no route) |
| `AUTENTIQUE_WEBHOOK_PRUNE_AFTER_DAYS` | `30` |
| `AUTENTIQUE_RATE_LIMIT_MAX_ATTEMPTS` | `60` per minute, for the jobs (`0`: off) |
| `AUTENTIQUE_QUEUE_CONNECTION`, `AUTENTIQUE_QUEUE` | the app's defaults |

## Usage

```go
func send(r *web.Request) *web.Response {
	a := autentique.From(r)

	doc, err := a.CreateDocument(r,
		autentique.Object{"name": "Contract"},
		[]autentique.Object{{"email": "ada@acme.com", "action": "SIGN"}},
		httpclient.AttachFile("storage/contract.pdf"), "")

	a.Document(r, id)
	a.Documents(r, 1, 20)
	a.CreateSigner(r, id, autentique.Object{"email": "bob@acme.com", "action": "SIGN"})
	a.CreateLinkToSignature(r, publicID)
	a.ResendSignatures(r, []string{publicID})
	a.CreateFolder(r, "Contracts", "")
	a.MoveDocumentToFolder(r, id, folderID)
	a.DeleteDocument(r, id)
	// ...
}
```

To run any other query or mutation, use `a.Query(ctx, query, variables)`. It returns the `data` object. To build a client without the package's env reading, use `autentique.WithConfig(cfg)`.

## Verifying webhooks yourself

The webhook route below does this for you. To handle webhooks in your own route:

```go
func webhook(r *web.Request) *web.Response {
	body, _ := io.ReadAll(r.Body)
	if !autentique.From(r).VerifyWebhook(body, r.Header.Get("X-Autentique-Signature")) {
		return web.Abort(http.StatusUnauthorized)
	}
	event, ok := autentique.ParseWebhook(body)
	if ok && event.Type() == "document.finished" {
		documentID := event.Object()["id"]
		// ...
	}
	return web.NoContent()
}
```

The signature is `hex(hmac_sha256(body, secret))`, compared in constant time.

## Database, jobs and webhooks

`Register` also adds the `autentique_documents`, `autentique_signatures` and `autentique_webhook_calls` tables (run `migrate`) and three queued jobs:

| Job | Does |
|---|---|
| `CreateDocument` | Uploads a file (`Path` on a storage `Disk`, or a local path when `Disk` is empty) and stores the document with its signatures. `DocumentableType`/`DocumentableID` link it to one of your models. |
| `SyncDocument` | Fetches a document and stores it. Dispatches for the same document within 5 seconds collapse into one. |
| `ProcessWebhookCall` | Applies a stored webhook, then dispatches its `autentique.WebhookEvent`. |

```go
a := autentique.From(r)
a.Dispatch(r, autentique.CreateDocument{
	Document:         autentique.Object{"name": "Contract"},
	Signers:          []autentique.Object{{"email": "ada@acme.com", "action": "SIGN"}},
	Path:             "contracts/42.pdf",
	Disk:             "local",
	DocumentableType: model.MorphName[models.Order](),
	DocumentableID:   "42",
})

docs, err := autentique.DocumentsFor(model.MorphName[models.Order](), "42").Get(r)
docs[0].Status // pending, signed or rejected, from the stored signatures
```

`Dispatch` uses `AUTENTIQUE_QUEUE_CONNECTION` and `AUTENTIQUE_QUEUE`. `autentique.StoreDocument(ctx, data, type, id)` stores any API or webhook payload. Fields the payload doesn't carry keep their stored value.

The jobs stay under `AUTENTIQUE_RATE_LIMIT_MAX_ATTEMPTS` requests per minute, counted in the default cache store. Use `database` or `redis` there so every worker shares the count. A job over the limit, or one the API answers with a 429, goes back to the queue. `CreateDocument` is never retried after another error, because the document may already exist and its credits be spent.

With `AUTENTIQUE_WEBHOOK_SECRET` set, `POST /autentique/webhook` (named `autentique.webhook`, no middleware group) receives the webhooks:

1. It checks `X-Autentique-Signature` and answers 403 when it doesn't match.
2. It stores the call once per event id, so redeliveries are ignored.
3. It queues `ProcessWebhookCall`, which updates the document and its signatures. A signature that arrives before its document queues a `SyncDocument`.

Listen for the event to react:

```go
laravel.Listen(func(ctx context.Context, e autentique.WebhookEvent) error {
	if e.Type() == "document.finished" {
		// ...
	}
	return nil
})
```

A daily task deletes the calls older than `AUTENTIQUE_WEBHOOK_PRUNE_AFTER_DAYS`. A deleted document keeps its row with `DeletedAt` set; `autentique.Documents()` leaves it out.

## Errors

Where the PHP package throws, this package returns an error:

- **Non-2xx answer or GraphQL `errors`:** `*autentique.APIError{Status, Message, Errors}`. `Message` is `errors[0].message`. `Validation()` maps fields to messages from `extensions.validation`.
- **HTTP 429:** `*autentique.RateLimitError{RetryAfter}`, in seconds. The API allows 60 requests per minute.
- **No token:** `autentique.ErrMissingToken`.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
