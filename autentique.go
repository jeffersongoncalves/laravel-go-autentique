// Package autentique is an Autentique (Brazilian e-signature) GraphQL client for Laravel for Go:
// account, documents (with multipart upload), signers, signature links and folders. It also keeps
// documents and signatures in the database, with queued jobs to create and sync them and a webhook
// route that updates them.
package autentique

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/httpclient"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"
)

// Object is a JSON object.
type Object = map[string]any

// Fields requested for documents, signers and folders.
const (
	DocumentFields = "id name refusable sortable sandbox created_at files { original signed pades } signatures { public_id name email created_at action { name } link { short_link } user { id name email } viewed { created_at } signed { created_at } rejected { created_at } }"
	SignerFields   = "public_id name email delivery_method created_at action { name } link { id short_link }"
	FolderFields   = "id name type path created_at"
)

// Config holds the package settings, read from AUTENTIQUE_* env vars.
type Config struct {
	Token   string // AUTENTIQUE_TOKEN
	URL     string // AUTENTIQUE_URL, default https://api.autentique.com.br/v2/graphql
	Sandbox bool   // AUTENTIQUE_SANDBOX: create sandbox documents and list them
	// WebhookSecret (AUTENTIQUE_WEBHOOK_SECRET) checks webhooks. Without it there is no webhook route.
	WebhookSecret string
	// WebhookPath (AUTENTIQUE_WEBHOOK_PATH), default autentique/webhook. Empty leaves the route out.
	WebhookPath string
	// WebhookPruneAfterDays (AUTENTIQUE_WEBHOOK_PRUNE_AFTER_DAYS), default 30.
	WebhookPruneAfterDays int
	// RateLimit (AUTENTIQUE_RATE_LIMIT_MAX_ATTEMPTS), default 60: requests per minute of the
	// package's jobs, counted in the default cache store. 0 turns it off.
	RateLimit int
	// QueueConnection (AUTENTIQUE_QUEUE_CONNECTION) and Queue (AUTENTIQUE_QUEUE) are where the
	// package's jobs go; empty for the app's defaults.
	QueueConnection string
	Queue           string
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{URL: "https://api.autentique.com.br/v2/graphql", WebhookPath: "autentique/webhook",
		WebhookPruneAfterDays: 30, RateLimit: 60}
}

// ErrMissingToken is returned when AUTENTIQUE_TOKEN is empty.
var ErrMissingToken = errors.New("autentique: token is not configured (AUTENTIQUE_TOKEN)")

// APIError is a non-2xx answer or a GraphQL errors list.
type APIError struct {
	Status  int
	Message string // errors[0].message, else message, else a generic text
	Errors  any    // the raw GraphQL errors
}

func (e *APIError) Error() string { return "autentique: " + e.Message }

// Validation returns field → messages from errors[].extensions.validation.
func (e *APIError) Validation() map[string][]any {
	out := map[string][]any{}
	list, _ := e.Errors.([]any)
	for _, item := range list {
		entry, _ := item.(Object)
		extensions, _ := entry["extensions"].(Object)
		validation, _ := extensions["validation"].(Object)
		for field, messages := range validation {
			if many, ok := messages.([]any); ok {
				out[field] = append(out[field], many...)
			} else {
				out[field] = append(out[field], messages)
			}
		}
	}
	return out
}

// RateLimitError is HTTP 429; the API allows 60 requests per minute.
type RateLimitError struct {
	RetryAfter int // seconds
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("autentique: rate limit reached, retry in %ds", e.RetryAfter)
}

// Autentique is the package and the client.
type Autentique struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *Autentique {
	return &Autentique{configure: configure}
}

// WithConfig returns a client for cfg, without the package's env reading.
func WithConfig(cfg Config) *Autentique {
	return &Autentique{config: cfg}
}

// Register reads AUTENTIQUE_* and installs the client, the migration and the jobs. With a webhook
// secret it also adds the webhook route (no middleware group, named autentique.webhook) and the
// daily prune of old calls.
func (a *Autentique) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Token = env.String("AUTENTIQUE_TOKEN", "")
	cfg.URL = env.String("AUTENTIQUE_URL", cfg.URL)
	cfg.Sandbox = env.Bool("AUTENTIQUE_SANDBOX", false)
	cfg.WebhookSecret = env.String("AUTENTIQUE_WEBHOOK_SECRET", "")
	cfg.WebhookPath = env.String("AUTENTIQUE_WEBHOOK_PATH", cfg.WebhookPath)
	cfg.WebhookPruneAfterDays = env.Int("AUTENTIQUE_WEBHOOK_PRUNE_AFTER_DAYS", cfg.WebhookPruneAfterDays)
	cfg.RateLimit = env.Int("AUTENTIQUE_RATE_LIMIT_MAX_ATTEMPTS", cfg.RateLimit)
	cfg.QueueConnection = env.String("AUTENTIQUE_QUEUE_CONNECTION", "")
	cfg.Queue = env.String("AUTENTIQUE_QUEUE", "")
	for _, configure := range a.configure {
		configure(&cfg)
	}
	a.config = cfg
	app.Services(a)
	app.Migrations(Migrations...)
	app.Jobs(CreateDocument{}, SyncDocument{}, ProcessWebhookCall{})
	if webhook := strings.Trim(cfg.WebhookPath, "/"); cfg.WebhookSecret != "" && webhook != "" {
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post("/"+webhook, a.receive).Name("autentique.webhook")
		})
		app.Schedule(func(_ context.Context, s *schedule.Schedule) {
			s.Call("autentique:prune-webhook-calls", func(ctx context.Context) error {
				_, err := PruneWebhookCalls(ctx)
				return err
			}).Daily()
		})
	}
	return nil
}

// From returns the Autentique installed on ctx's application.
func From(ctx context.Context) *Autentique {
	return laravel.ServicesOf[*Autentique](ctx)
}

// literal JSON-encodes a value as a GraphQL literal (strings, numbers, lists, null).
func literal(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "null"
	}
	return string(encoded)
}

func (a *Autentique) client() (*httpclient.Client, error) {
	if a.config.Token == "" {
		return nil, ErrMissingToken
	}
	return httpclient.Token(a.config.Token).AcceptJSON(), nil
}

func send(ctx context.Context, client *httpclient.Client, uri string) (Object, error) {
	res, err := client.Post(ctx, uri)
	if err != nil {
		return nil, err
	}
	if res.Status == 429 {
		retry, err := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After")))
		if err != nil || retry <= 0 {
			retry = 60
		}
		return nil, &RateLimitError{RetryAfter: retry}
	}
	var body Object
	_ = json.Unmarshal(res.Body, &body)
	if res.Failed() || body["errors"] != nil {
		message := fmt.Sprintf("Autentique request failed with status %d.", res.Status)
		if list, ok := body["errors"].([]any); ok && len(list) > 0 {
			if first, ok := list[0].(Object); ok {
				if text, ok := first["message"].(string); ok {
					message = text
				}
			}
		} else if text, ok := body["message"].(string); ok {
			message = text
		}
		return nil, &APIError{Status: res.Status, Message: message, Errors: body["errors"]}
	}
	data, _ := body["data"].(Object)
	if data == nil {
		data = Object{}
	}
	return data, nil
}

// Query runs any query or mutation and returns data.
func (a *Autentique) Query(ctx context.Context, query string, variables Object) (Object, error) {
	client, err := a.client()
	if err != nil {
		return nil, err
	}
	if variables == nil {
		variables = Object{}
	}
	return send(ctx, client.JSON(Object{"query": query, "variables": variables}), a.config.URL)
}

func (a *Autentique) fetch(ctx context.Context, field, query string, variables Object) (any, error) {
	data, err := a.Query(ctx, query, variables)
	if err != nil {
		return nil, err
	}
	return data[field], nil
}

func (a *Autentique) mutate(ctx context.Context, field, arguments string) (bool, error) {
	data, err := a.Query(ctx, fmt.Sprintf("mutation { %s(%s) }", field, arguments), nil)
	if err != nil {
		return false, err
	}
	ok, _ := data[field].(bool)
	return ok, nil
}

// Me returns the account, subscription and organization.
func (a *Autentique) Me(ctx context.Context) (any, error) {
	return a.fetch(ctx, "me", "query { me { id name email phone cpf cnpj birthday subscription { has_premium_features documents credits } organization { id uuid name cnpj } } }", nil)
}

// Document returns one document.
func (a *Autentique) Document(ctx context.Context, id string) (any, error) {
	return a.fetch(ctx, "document", fmt.Sprintf("query { document(id: %s) { %s } }", literal(id), DocumentFields), nil)
}

// Documents returns { total, data: [...] }; sandbox documents too when Sandbox is on.
func (a *Autentique) Documents(ctx context.Context, page, limit int) (any, error) {
	sandbox := ""
	if a.config.Sandbox {
		sandbox = ", showSandbox: true"
	}
	q := fmt.Sprintf("query { documents(limit: %d, page: %d%s) { total data { %s } } }", limit, page, sandbox, DocumentFields)
	return a.fetch(ctx, "documents", q, nil)
}

// CreateDocument creates a document from a file (GraphQL multipart upload). folderID may be "".
func (a *Autentique) CreateDocument(ctx context.Context, document Object, signers []Object, file httpclient.Attachment, folderID string) (any, error) {
	client, err := a.client()
	if err != nil {
		return nil, err
	}
	arguments := "document: $document, signers: $signers, file: $file"
	if a.config.Sandbox {
		arguments += ", sandbox: true"
	}
	if folderID != "" {
		arguments += ", folder_id: " + literal(folderID)
	}
	operations := Object{
		"query":     fmt.Sprintf("mutation CreateDocumentMutation($document: DocumentInput!, $signers: [SignerInput!]!, $file: Upload!) { createDocument(%s) { %s } }", arguments, DocumentFields),
		"variables": Object{"document": document, "signers": signers, "file": nil},
	}
	form := url.Values{
		"operations": {literal(operations)},
		"map":        {literal(Object{"file": []string{"variables.file"}})},
	}
	data, err := send(ctx, client.Form(form).Attach("file", file), a.config.URL)
	if err != nil {
		return nil, err
	}
	return data["createDocument"], nil
}

// UpdateDocument changes a document's settings.
func (a *Autentique) UpdateDocument(ctx context.Context, id string, document Object) (any, error) {
	return a.fetch(ctx, "updateDocument",
		"mutation UpdateDocument($id: UUID!, $document: UpdateDocumentInput!) { updateDocument(id: $id, document: $document) { id name message reminder refusable sortable deadline_at created_at } }",
		Object{"id": id, "document": document})
}

// DeleteDocument deletes a document.
func (a *Autentique) DeleteDocument(ctx context.Context, id string) (bool, error) {
	return a.mutate(ctx, "deleteDocument", "id: "+literal(id))
}

// SignDocument signs a document as the token's user.
func (a *Autentique) SignDocument(ctx context.Context, id string) (bool, error) {
	return a.mutate(ctx, "signDocument", "id: "+literal(id))
}

// MoveDocumentToFolder moves a document; folderID "" moves it to the root.
func (a *Autentique) MoveDocumentToFolder(ctx context.Context, documentID, folderID string) (bool, error) {
	var folder any
	if folderID != "" {
		folder = folderID
	}
	return a.mutate(ctx, "moveDocumentToFolder", fmt.Sprintf("document_id: %s, folder_id: %s", literal(documentID), literal(folder)))
}

// CreateSigner adds a signer to a document.
func (a *Autentique) CreateSigner(ctx context.Context, documentID string, signer Object) (any, error) {
	q := fmt.Sprintf("mutation CreateSigner($document_id: UUID!, $signer: SignerInput!) { createSigner(document_id: $document_id, signer: $signer) { %s } }", SignerFields)
	return a.fetch(ctx, "createSigner", q, Object{"document_id": documentID, "signer": signer})
}

// DeleteSigner removes a signer from a document.
func (a *Autentique) DeleteSigner(ctx context.Context, documentID, publicID string) (bool, error) {
	return a.mutate(ctx, "deleteSigner", fmt.Sprintf("public_id: %s, document_id: %s", literal(publicID), literal(documentID)))
}

// ResendSignatures resends the signature requests.
func (a *Autentique) ResendSignatures(ctx context.Context, publicIDs []string) (bool, error) {
	return a.mutate(ctx, "resendSignatures", "public_ids: "+literal(publicIDs))
}

// CreateLinkToSignature returns a short signing link for one signer.
func (a *Autentique) CreateLinkToSignature(ctx context.Context, publicID string) (string, error) {
	link, err := a.fetch(ctx, "createLinkToSignature", fmt.Sprintf("mutation { createLinkToSignature(public_id: %s) { short_link } }", literal(publicID)), nil)
	if err != nil {
		return "", err
	}
	object, _ := link.(Object)
	short, _ := object["short_link"].(string)
	return short, nil
}

// Folders returns { total, data: [...] }.
func (a *Autentique) Folders(ctx context.Context, page, limit int) (any, error) {
	return a.fetch(ctx, "folders", fmt.Sprintf("query { folders(limit: %d, page: %d) { total data { %s } } }", limit, page, FolderFields), nil)
}

// Folder returns one folder.
func (a *Autentique) Folder(ctx context.Context, id string) (any, error) {
	return a.fetch(ctx, "folder", fmt.Sprintf("query { folder(id: %s) { %s } }", literal(id), FolderFields), nil)
}

// CreateFolder creates a folder; parentID may be "".
func (a *Autentique) CreateFolder(ctx context.Context, name, parentID string) (any, error) {
	var parent any
	if parentID != "" {
		parent = parentID
	}
	q := fmt.Sprintf("mutation CreateFolder($parentId: UUID, $folder: FolderInput!) { createFolder(parent_id: $parentId, folder: $folder) { %s } }", FolderFields)
	return a.fetch(ctx, "createFolder", q, Object{"parentId": parent, "folder": Object{"name": name}})
}

// DeleteFolder deletes a folder.
func (a *Autentique) DeleteFolder(ctx context.Context, id string) (bool, error) {
	return a.mutate(ctx, "deleteFolder", "id: "+literal(id))
}

// DocumentsByFolder returns { total, data: [...] } for one folder.
func (a *Autentique) DocumentsByFolder(ctx context.Context, folderID string, page, limit int) (any, error) {
	q := fmt.Sprintf("query { documentsByFolder(folder_id: %s, limit: %d, page: %d) { total data { %s } } }", literal(folderID), limit, page, DocumentFields)
	return a.fetch(ctx, "documentsByFolder", q, nil)
}

// VerifyWebhook checks an X-Autentique-Signature header against the configured secret.
func (a *Autentique) VerifyWebhook(body []byte, signature string) bool {
	return VerifyWebhook(body, signature, a.config.WebhookSecret)
}

// VerifyWebhook reports whether signature is hex(hmac_sha256(body, secret)), in constant time.
func VerifyWebhook(body []byte, signature, secret string) bool {
	expected, err := hex.DecodeString(strings.TrimSpace(signature))
	if err != nil || secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), expected)
}

// WebhookEvent is a decoded webhook payload. [ProcessWebhookCall] dispatches it as an event, once
// the stored documents are up to date.
type WebhookEvent struct {
	Payload Object
}

// ParseWebhook decodes a webhook body; ok is false without an event.id.
func ParseWebhook(body []byte) (event WebhookEvent, ok bool) {
	if err := json.Unmarshal(body, &event.Payload); err != nil {
		return WebhookEvent{}, false
	}
	return event, event.ID() != ""
}

func (e WebhookEvent) event() Object {
	event, _ := e.Payload["event"].(Object)
	return event
}

// ID is event.id.
func (e WebhookEvent) ID() string {
	id, _ := e.event()["id"].(string)
	return id
}

// Type is event.type, e.g. document.finished or signature.accepted.
func (e WebhookEvent) Type() string {
	kind, _ := e.event()["type"].(string)
	return kind
}

// Object is the document or signature the event is about.
func (e WebhookEvent) Object() Object {
	data, _ := e.event()["data"].(Object)
	if object, ok := data["object"].(Object); ok {
		return object
	}
	return data
}

// PreviousAttributes are the values before the change.
func (e WebhookEvent) PreviousAttributes() Object {
	data, _ := e.event()["data"].(Object)
	if previous, ok := data["previous_attributes"].(Object); ok {
		return previous
	}
	previous, _ := e.event()["previous_attributes"].(Object)
	return previous
}
