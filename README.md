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
| `AUTENTIQUE_WEBHOOK_SECRET` | none (for `VerifyWebhook`) |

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

## Webhooks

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
