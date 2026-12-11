package autentique

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/httpclient"
	"go.laravel.com/model"
	"go.laravel.com/queue"
	"go.laravel.com/rate"
	"go.laravel.com/storage"
	"go.laravel.com/web"
)

// maxWebhookBody caps what the webhook route reads before it can check the signature.
const maxWebhookBody = 10 << 20

// maxFile caps what CreateDocument reads into memory from a storage disk.
const maxFile = 64 << 20

// Dispatch queues one of the package's jobs on the configured connection and queue.
func (a *Autentique) Dispatch(ctx context.Context, job any) (queue.JobID, error) {
	pending := queue.Delay(0)
	if a.config.QueueConnection != "" {
		pending = pending.OnConnection(a.config.QueueConnection)
	}
	if a.config.Queue != "" {
		pending = pending.OnQueue(a.config.Queue)
	}
	return pending.Dispatch(ctx, job)
}

// throttle keeps the jobs of every worker under RateLimit requests per minute: a job over the
// limit goes back to the queue until there is room. So does one the API answers with a 429.
func throttle(ctx context.Context, next func(ctx context.Context) error) error {
	cfg := From(ctx).config
	if cfg.RateLimit > 0 {
		token := sha256.Sum256([]byte(cfg.Token))
		if _, err := rate.Attempt(ctx, "autentique:"+hex.EncodeToString(token[:]), rate.PerMinute(cfg.RateLimit)); err != nil {
			return err
		}
	}
	err := next(ctx)
	var limited *RateLimitError
	if errors.As(err, &limited) {
		return queue.Release(time.Duration(limited.RetryAfter) * time.Second)
	}
	return err
}

// CreateDocument uploads a document to Autentique and stores it with its signatures.
type CreateDocument struct {
	Document Object   // DocumentInput
	Signers  []Object // SignerInput list
	// Path is a path on the storage disk Disk, or a local path when Disk is "".
	Path string
	Disk string
	// DocumentableType and DocumentableID link the document to one of the app's models.
	DocumentableType string
	DocumentableID   string
	FolderID         string
}

func (CreateDocument) JobName() string { return "autentique.create-document" }

func (CreateDocument) JobOptions() queue.Options { return queue.Options{RetryFor: 24 * time.Hour} }

func (CreateDocument) Middleware() []queue.Middleware { return []queue.Middleware{throttle} }

// Handle never retries after an error other than a rate limit: the document may already exist at
// Autentique, and the credits be spent.
func (j CreateDocument) Handle(ctx context.Context) error {
	file := httpclient.AttachFile(j.Path)
	if j.Disk != "" {
		contents, err := storage.Use(j.Disk).GetWithLimit(ctx, j.Path, maxFile)
		if err != nil {
			return queue.Fail(err)
		}
		file = httpclient.AttachData(contents, path.Base(j.Path))
	}
	created, err := From(ctx).CreateDocument(ctx, j.Document, j.Signers, file, j.FolderID)
	var limited *RateLimitError
	if errors.As(err, &limited) {
		return err
	}
	if err != nil {
		return queue.Fail(err)
	}
	data, _ := created.(Object)
	if _, err := StoreDocument(ctx, data, j.DocumentableType, j.DocumentableID); err != nil {
		return queue.Fail(err)
	}
	return nil
}

// SyncDocument fetches a document from the API and stores it with its signatures. Dispatches for
// the same document within a few seconds collapse into one.
type SyncDocument struct {
	AutentiqueID string
}

func (SyncDocument) JobName() string { return "autentique.sync-document" }

func (SyncDocument) JobOptions() queue.Options {
	return queue.Options{RetryFor: 24 * time.Hour, MaxErrors: 3, Backoff: []time.Duration{10 * time.Second, time.Minute},
		DebounceFor: 5 * time.Second, MaxWait: time.Minute}
}

func (j SyncDocument) DebounceID() string { return j.AutentiqueID }

func (SyncDocument) Middleware() []queue.Middleware { return []queue.Middleware{throttle} }

func (j SyncDocument) Handle(ctx context.Context) error {
	found, err := From(ctx).Document(ctx, j.AutentiqueID)
	if err != nil {
		return err
	}
	data, _ := found.(Object)
	_, err = StoreDocument(ctx, data, "", "")
	return err
}

// ProcessWebhookCall applies a stored webhook to the stored documents and signatures, then
// dispatches its [WebhookEvent].
type ProcessWebhookCall struct {
	Call WebhookCall `queue:"model"`
}

func (ProcessWebhookCall) JobName() string { return "autentique.process-webhook-call" }

func (ProcessWebhookCall) JobOptions() queue.Options {
	return queue.Options{Tries: 3, Backoff: []time.Duration{10 * time.Second, time.Minute}}
}

func (j ProcessWebhookCall) Handle(ctx context.Context) error {
	received := WebhookEvent{Payload: j.Call.Payload.V}
	err := db.Transaction(ctx, func(ctx context.Context) error { return apply(ctx, received) })
	if err != nil {
		return errors.Join(err, model.Update(ctx, &j.Call, db.Values{"exception": err.Error()}))
	}
	if err := model.Update(ctx, &j.Call, db.Values{"processed_at": date.Now(ctx), "exception": nil}); err != nil {
		return err
	}
	return event.Dispatch(ctx, received)
}

func apply(ctx context.Context, received WebhookEvent) error {
	kind, object := received.Type(), received.Object()
	if id, _ := object["id"].(string); id != "" && strings.HasPrefix(kind, "document.") {
		return applyDocument(ctx, kind, id, object)
	}
	if id, _ := object["public_id"].(string); id != "" && strings.HasPrefix(kind, "signature.") {
		return applySignature(ctx, kind, id, object)
	}
	return nil
}

func applyDocument(ctx context.Context, kind, id string, object Object) error {
	if kind == "document.deleted" {
		document, err := Documents().WhereEq("autentique_id", id).First(ctx)
		if db.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		return model.Update(ctx, &document, db.Values{"deleted_at": date.Now(ctx)})
	}
	document, err := StoreDocument(ctx, object, "", "")
	if err != nil || kind != "document.finished" {
		return err
	}
	values := db.Values{"status": StatusSigned}
	if document.FinishedAt == nil {
		values["finished_at"] = date.Now(ctx)
	}
	return model.Update(ctx, &document, values)
}

func applySignature(ctx context.Context, kind, publicID string, object Object) error {
	id, _ := object["document"].(string)
	if id == "" {
		return nil
	}
	document, err := model.Query[Document]().WhereEq("autentique_id", id).First(ctx)
	if db.IsNotFound(err) {
		// Events arrive out of order: a signature can come before its document.created.
		_, err = From(ctx).Dispatch(ctx, SyncDocument{AutentiqueID: id})
		return err
	}
	if err != nil || document.DeletedAt != nil {
		return err
	}
	if kind == "signature.deleted" {
		_, err = model.Query[Signature]().WhereEq("public_id", publicID).Delete(ctx)
	} else {
		err = storeSignature(ctx, document, object)
	}
	if err != nil {
		return err
	}
	return document.RefreshStatus(ctx)
}

// receive is the webhook route: it checks the signature, stores the call once per event id and
// leaves the work to the queue, because Autentique expects a fast 2xx.
func (a *Autentique) receive(r *web.Request) *web.Response {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxWebhookBody))
	if err != nil {
		return web.Abort(http.StatusBadRequest)
	}
	if !a.VerifyWebhook(body, r.Header.Get("X-Autentique-Signature")) {
		return web.Abort(http.StatusForbidden)
	}
	received, ok := ParseWebhook(body)
	if !ok {
		return web.Abort(http.StatusBadRequest)
	}
	call, created, err := model.FirstOrCreate[WebhookCall](r, db.Values{"event_id": received.ID()},
		db.Values{"type": received.Type(), "payload": db.NewJSON(received.Payload)})
	if err != nil {
		return web.Fail(err)
	}
	if created {
		if _, err := a.Dispatch(r, ProcessWebhookCall{Call: call}); err != nil {
			// Forget the call, or the redelivery would be taken for a duplicate and lost.
			return web.Fail(errors.Join(err, model.Delete(r, &call)))
		}
	}
	return web.Text("")
}

// PruneWebhookCalls deletes the calls received more than WebhookPruneAfterDays ago. Register
// schedules it daily when the webhook route is on.
func PruneWebhookCalls(ctx context.Context) (int64, error) {
	before := date.Now(ctx).AddDate(0, 0, -From(ctx).config.WebhookPruneAfterDays)
	return model.Query[WebhookCall]().Where("created_at", "<", before).Delete(ctx)
}
