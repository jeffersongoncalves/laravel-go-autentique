package autentique_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/queuetest"
	"go.laravel.com/storage"
	"go.laravel.com/webtest"

	autentique "github.com/jeffersongoncalves/laravel-go-autentique"
)

type object = autentique.Object

func newDBApp(t *testing.T, env map[string]string, listeners ...laravel.Listener) *laraveltest.Client {
	t.Helper()
	vars := map[string]string{"DATABASE_URL": "sqlite::memory:", "AUTENTIQUE_TOKEN": "tok", "AUTENTIQUE_WEBHOOK_SECRET": "webhook-secret"}
	for k, v := range env {
		vars[k] = v
	}
	return laraveltest.New(t, laravel.Options{
		Drivers:   []db.Driver{sqlite.Driver},
		Packages:  []laravel.Package{autentique.New()},
		Listeners: listeners,
	}, laraveltest.Env(vars), laraveltest.RefreshDatabase, laraveltest.FakeDisk("local"))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func first(t *testing.T, client *laraveltest.Client) autentique.Document {
	t.Helper()
	document, err := autentique.Documents().First(client.Context())
	must(t, err)
	return document
}

func signature(t *testing.T, client *laraveltest.Client, publicID string) autentique.Signature {
	t.Helper()
	s, err := model.Query[autentique.Signature]().WhereEq("public_id", publicID).First(client.Context())
	must(t, err)
	return s
}

func count[T any](t *testing.T, client *laraveltest.Client) int {
	t.Helper()
	n, err := model.Query[T]().Count(client.Context())
	must(t, err)
	return n
}

// apiDocument is API-shaped: action { name }, signed { created_at }.
func apiDocument() object {
	return object{
		"id": "doc-1", "name": "Contract", "sandbox": true,
		"files": object{"original": "https://files/original.pdf", "signed": nil},
		"signatures": []any{
			object{"public_id": "sig-1", "name": nil, "email": "ana@example.com", "action": object{"name": "SIGN"}, "link": nil, "viewed": nil, "signed": nil, "rejected": nil},
			object{"public_id": "sig-2", "name": "Witness", "email": nil, "action": object{"name": "SIGN_AS_A_WITNESS"}, "link": object{"short_link": "https://assina.ae/x"}, "viewed": object{"created_at": "2025-01-31 12:00:00"}, "signed": nil, "rejected": nil},
		},
	}
}

// webhookDocument is webhook-shaped: user { ... }, action: "Sign", signed: "2025-...".
func webhookDocument() object {
	return object{
		"id": "doc-1", "object": "document", "name": "Contract", "sandbox": false,
		"files": object{"original": "https://files/original.pdf", "signed": "https://files/signed.pdf"},
		"signatures": []any{
			object{"public_id": "sig-1", "user": object{"name": "Ana", "email": "ana@example.com"}, "document": "doc-1", "action": "Sign", "viewed": "2025-01-30T12:49:01.000000Z", "signed": "2025-01-30T12:50:00.000000Z", "rejected": nil},
			object{"public_id": "sig-2", "user": object{"name": "Bia", "email": "bia@example.com"}, "document": "doc-1", "action": "Sign", "viewed": nil, "signed": nil, "rejected": nil},
		},
	}
}

func deliver(t *testing.T, client *laraveltest.Client, kind string, data object, eventID string, signed ...string) *webtest.Response {
	t.Helper()
	body, err := json.Marshal(object{"object": "webhook", "event": object{"id": eventID, "type": kind, "data": data}})
	must(t, err)
	mac := hmac.New(sha256.New, []byte("webhook-secret"))
	mac.Write(body)
	header := hex.EncodeToString(mac.Sum(nil))
	if len(signed) > 0 {
		header = signed[0]
	}
	req := httptest.NewRequest("POST", "/autentique/webhook", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Autentique-Signature", header)
	return client.Do(req)
}

func graphQL(field string, document object) httpclienttest.Response {
	return httpclienttest.JSON(object{"data": object{field: document}})
}

func TestCreatesTheDocumentFromADiskAndLinksItToAModel(t *testing.T) {
	client := newDBApp(t, nil)
	ctx := client.Context()
	must(t, storage.Use("local").Put(ctx, "contracts/contract.pdf", []byte("%PDF-1.4")))
	fake := httpclienttest.New(client).Respond("*", graphQL("createDocument", apiDocument()))

	_, err := autentique.From(ctx).Dispatch(ctx, autentique.CreateDocument{
		Document: object{"name": "Contract"}, Signers: []object{{"email": "ana@example.com", "action": "SIGN"}},
		Path: "contracts/contract.pdf", Disk: "local", DocumentableType: "user", DocumentableID: "7",
	})
	must(t, err)

	document, err := autentique.DocumentsFor("user", "7").First(ctx)
	must(t, err)
	if document.AutentiqueID != "doc-1" || !document.Sandbox || document.Status != autentique.StatusPending ||
		document.SignaturesCount != 2 || *document.OriginalURL != "https://files/original.pdf" || document.SignedURL != nil {
		t.Errorf("document = %+v", document)
	}
	witness := signature(t, client, "sig-2")
	if *witness.Action != "SIGN_AS_A_WITNESS" || *witness.Link != "https://assina.ae/x" || witness.ViewedAt == nil {
		t.Errorf("witness = %+v", witness)
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		return len(req.Files) == 1 && string(req.Files[0].Contents) == "%PDF-1.4"
	})
}

func TestCreateDocumentIsNeverRetriedAfterAnError(t *testing.T) {
	client := newDBApp(t, nil)
	must(t, storage.Use("local").Put(client.Context(), "a.pdf", []byte("%PDF")))
	httpclienttest.New(client).Respond("*", httpclienttest.Text("oops").WithStatus(502))

	job := autentique.CreateDocument{Path: "a.pdf", Disk: "local"}
	var apiErr *autentique.APIError
	result := client.Attempt(job).AssertFailed()
	if !errors.As(result.Err, &apiErr) || apiErr.Status != 502 {
		t.Errorf("err = %v", result.Err)
	}
}

func TestJobsGoBackToTheQueueAtTheRateLimit(t *testing.T) {
	client := newDBApp(t, map[string]string{"AUTENTIQUE_RATE_LIMIT_MAX_ATTEMPTS": "1"})
	fake := httpclienttest.New(client).Respond("*", graphQL("document", apiDocument()))

	client.Attempt(autentique.SyncDocument{AutentiqueID: "doc-1"}).AssertSucceeded()
	client.Attempt(autentique.SyncDocument{AutentiqueID: "doc-1"}).AssertReleased()
	fake.AssertSentCount(1)
}

func TestJobsWaitForTheRetryAfterOfA429(t *testing.T) {
	client := newDBApp(t, nil)
	must(t, storage.Use("local").Put(client.Context(), "a.pdf", []byte("%PDF")))
	httpclienttest.New(client).Respond("*", httpclienttest.Text("").WithStatus(429).WithHeader("Retry-After", "7"))

	client.Attempt(autentique.SyncDocument{AutentiqueID: "doc-1"}).AssertReleasedAfter(7 * time.Second)
	client.Attempt(autentique.CreateDocument{Path: "a.pdf", Disk: "local"}).AssertReleasedAfter(7 * time.Second)
}

func TestSyncKeepsFieldsThePayloadDoesNotCarry(t *testing.T) {
	client := newDBApp(t, nil)
	ctx := client.Context()
	_, err := autentique.StoreDocument(ctx, apiDocument(), "user", "7")
	must(t, err)
	httpclienttest.New(client).Respond("*", graphQL("document", object{"id": "doc-1", "signatures": []any{
		object{"public_id": "sig-2", "signed": object{"created_at": "2025-02-01 10:00:00"}},
	}}))

	client.Attempt(autentique.SyncDocument{AutentiqueID: "doc-1"}).AssertSucceeded()

	document, witness := first(t, client), signature(t, client, "sig-2")
	if *document.Name != "Contract" || *document.DocumentableID != "7" || document.SignedCount != 1 || document.Status != autentique.StatusPending {
		t.Errorf("document = %+v", document)
	}
	if *witness.Link != "https://assina.ae/x" || witness.SignedAt == nil || witness.ViewedAt == nil {
		t.Errorf("witness = %+v", witness)
	}
}

func TestWebhookStoresTheCallSyncsAndDispatchesTheEvent(t *testing.T) {
	client := newDBApp(t, nil)
	events := eventtest.New(client, eventtest.Only(autentique.WebhookEvent{}))

	deliver(t, client, "document.updated", webhookDocument(), "evt-1").AssertOK()

	document := first(t, client)
	if *document.Name != "Contract" || *document.SignedURL != "https://files/signed.pdf" || document.Status != autentique.StatusPending ||
		document.SignaturesCount != 2 || document.SignedCount != 1 {
		t.Errorf("document = %+v", document)
	}
	if email := *signature(t, client, "sig-1").Email; email != "ana@example.com" {
		t.Errorf("email = %s", email)
	}
	call, err := model.Query[autentique.WebhookCall]().First(client.Context())
	must(t, err)
	if call.ProcessedAt == nil || call.Type != "document.updated" {
		t.Errorf("call = %+v", call)
	}
	events.AssertDispatched(func(e autentique.WebhookEvent) bool {
		return e.Type() == "document.updated" && e.Object()["id"] == "doc-1"
	})
}

func TestWebhookReadsTheNestedObjectShape(t *testing.T) {
	client := newDBApp(t, nil)
	deliver(t, client, "document.created", object{"object": webhookDocument()}, "evt-1").AssertOK()
	first(t, client)
}

func TestTheLastAcceptedSignatureSignsTheDocument(t *testing.T) {
	client := newDBApp(t, nil)
	deliver(t, client, "document.created", webhookDocument(), "evt-1").AssertOK()
	deliver(t, client, "signature.accepted", object{"public_id": "sig-2", "document": "doc-1", "action": "Sign",
		"user": object{"name": "Bia"}, "signed": "2025-01-31T12:22:30.000000Z", "rejected": nil}, "evt-2").AssertOK()

	document := first(t, client)
	if !document.IsSigned() || document.FinishedAt == nil {
		t.Errorf("document = %+v", document)
	}
	if at := signature(t, client, "sig-2").SignedAt; at == nil || !at.Equal(time.Date(2025, 1, 31, 12, 22, 30, 0, time.UTC)) {
		t.Errorf("signed at %v", at)
	}
}

func TestRejectedAndDeletedSignatures(t *testing.T) {
	client := newDBApp(t, nil)
	deliver(t, client, "document.created", webhookDocument(), "evt-1").AssertOK()
	deliver(t, client, "signature.rejected", object{"public_id": "sig-2", "document": "doc-1", "rejected": "2025-01-31T12:22:30.000000Z"}, "evt-2").AssertOK()
	if !first(t, client).IsRejected() {
		t.Error("want rejected")
	}
	deliver(t, client, "signature.deleted", object{"public_id": "sig-2", "document": "doc-1"}, "evt-3").AssertOK()
	if document := first(t, client); document.SignaturesCount != 1 || !document.IsSigned() {
		t.Errorf("document = %+v", document)
	}
}

func TestFinishedAndDeletedDocuments(t *testing.T) {
	client := newDBApp(t, nil)
	deliver(t, client, "document.finished", webhookDocument(), "evt-1").AssertOK()
	if document := first(t, client); !document.IsSigned() || document.FinishedAt == nil {
		t.Errorf("document = %+v", document)
	}

	deliver(t, client, "document.deleted", object{"id": "doc-1", "object": "document"}, "evt-2").AssertOK()
	if live, err := autentique.Documents().Count(client.Context()); err != nil || live != 0 {
		t.Errorf("live = %d, %v", live, err)
	}
	if count[autentique.Document](t, client) != 1 {
		t.Error("the row should stay")
	}
}

func TestASignatureThatArrivesFirstSyncsTheDocument(t *testing.T) {
	client := newDBApp(t, map[string]string{"AUTENTIQUE_QUEUE": "signatures"})
	queued := queuetest.New(client, queuetest.Only(autentique.SyncDocument{}))

	deliver(t, client, "signature.viewed", object{"public_id": "sig-1", "document": "doc-9", "viewed": "2025-01-31T12:22:01.000000Z"}, "evt-1").AssertOK()

	queued.AssertPushed(func(job queuetest.Job[autentique.SyncDocument]) bool {
		return job.Job.AutentiqueID == "doc-9" && job.Queue == "signatures"
	})
}

func TestEachEventIDIsProcessedOnce(t *testing.T) {
	client := newDBApp(t, nil)
	queued := queuetest.New(client, queuetest.Only(autentique.ProcessWebhookCall{}))
	for range 2 {
		deliver(t, client, "document.updated", webhookDocument(), "evt-1").AssertOK()
	}
	if count[autentique.WebhookCall](t, client) != 1 {
		t.Error("want one call")
	}
	queued.AssertPushedTimes[autentique.ProcessWebhookCall](1)
}

func TestRejectsBadSignaturesAndPayloads(t *testing.T) {
	client := newDBApp(t, nil)
	for _, header := range []string{"deadbeef", ""} {
		deliver(t, client, "document.updated", webhookDocument(), "evt-1", header).AssertForbidden()
	}
	deliver(t, client, "document.updated", webhookDocument(), "").AssertStatus(400)
	if count[autentique.WebhookCall](t, client) != 0 {
		t.Error("nothing should be stored")
	}
}

func TestAFailedCallKeepsItsError(t *testing.T) {
	client := newDBApp(t, nil)
	call := autentique.WebhookCall{EventID: "evt-1", Type: "document.updated", Payload: db.NewJSON(object{
		"event": object{"id": "evt-1", "type": "document.updated", "data": object{"id": "doc-1", "signatures": []any{object{"name": "no id"}}}},
	})}
	must(t, model.Create(client.Context(), &call))

	client.Attempt(autentique.ProcessWebhookCall{Call: call}).AssertFailed()

	must(t, model.Refresh(client.Context(), &call))
	if call.Exception == nil || call.ProcessedAt != nil {
		t.Errorf("call = %+v", call)
	}
	if count[autentique.Document](t, client) != 0 {
		t.Error("the document should be rolled back")
	}
}

func TestARedeliveryIsProcessedWhenTheQueueRefusedTheFirst(t *testing.T) {
	calls := 0
	client := newDBApp(t, nil, laravel.Listen(func(_ context.Context, _ autentique.WebhookEvent) error {
		if calls++; calls == 1 {
			return errors.New("down")
		}
		return nil
	}))
	// The sync queue runs the job in the request, so its error is the dispatch's.
	deliver(t, client, "document.updated", webhookDocument(), "evt-1").AssertStatus(500)
	deliver(t, client, "document.updated", webhookDocument(), "evt-1").AssertOK()
	if calls != 2 || count[autentique.WebhookCall](t, client) != 1 {
		t.Errorf("calls = %d", calls)
	}
}

func TestPruneDeletesOldCalls(t *testing.T) {
	client := newDBApp(t, nil)
	ctx := client.Context()
	for id, age := range map[string]int{"old": 31, "new": 29} {
		call := autentique.WebhookCall{EventID: id, Type: "x", Payload: db.NewJSON(object{}), CreatedAt: client.Now().AddDate(0, 0, -age)}
		must(t, model.Create(ctx, &call))
	}
	deleted, err := autentique.PruneWebhookCalls(ctx)
	if err != nil || deleted != 1 || count[autentique.WebhookCall](t, client) != 1 {
		t.Errorf("deleted = %d, %v", deleted, err)
	}
}

func TestNoWebhookRouteWithoutASecret(t *testing.T) {
	client := newDBApp(t, map[string]string{"AUTENTIQUE_WEBHOOK_SECRET": ""})
	deliver(t, client, "document.updated", webhookDocument(), "evt-1").AssertNotFound()
}
