package autentique_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	autentique "github.com/jeffersongoncalves/laravel-go-autentique"
)

func newApp(t *testing.T, env map[string]string) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{Packages: []laravel.Package{autentique.New()}}, laraveltest.Env(env))
}

func TestQueriesSendGraphQLAndReturnTheField(t *testing.T) {
	client := newApp(t, map[string]string{"AUTENTIQUE_TOKEN": "tok", "AUTENTIQUE_SANDBOX": "true"})
	fake := httpclienttest.New(client).Respond("*", httpclienttest.JSON(map[string]any{
		"data": map[string]any{"documents": map[string]any{"total": 1, "data": []any{}}, "deleteDocument": true},
	}))
	a := autentique.From(client.Context())
	ctx := client.Context()

	docs, err := a.Documents(ctx, 2, 10)
	if err != nil || docs.(autentique.Object)["total"] != float64(1) {
		t.Fatalf("docs = %v, %v", docs, err)
	}
	if ok, err := a.DeleteDocument(ctx, `d"1`); !ok || err != nil {
		t.Fatalf("delete = %v, %v", ok, err)
	}

	fake.AssertSent(func(req *httpclienttest.Request) bool {
		body, _ := req.JSON[map[string]any]()
		query, _ := body["query"].(string)
		return req.URL == "https://api.autentique.com.br/v2/graphql" && req.HasHeader("Authorization", "Bearer tok") &&
			strings.Contains(query, "documents(limit: 10, page: 2, showSandbox: true)")
	})
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		body, _ := req.JSON[map[string]any]()
		return body["query"] == `mutation { deleteDocument(id: "d\"1") }`
	})
}

func TestCreateDocumentIsAMultipartUpload(t *testing.T) {
	client := newApp(t, map[string]string{"AUTENTIQUE_TOKEN": "tok"})
	fake := httpclienttest.New(client).Respond("*", httpclienttest.JSON(map[string]any{
		"data": map[string]any{"createDocument": map[string]any{"id": "doc1"}},
	}))
	doc, err := autentique.From(client.Context()).CreateDocument(client.Context(),
		autentique.Object{"name": "Contract"},
		[]autentique.Object{{"email": "a@b.c", "action": "SIGN"}},
		httpclient.AttachData([]byte("%PDF"), "contract.pdf"), "f1")
	if err != nil || doc.(autentique.Object)["id"] != "doc1" {
		t.Fatalf("doc = %v, %v", doc, err)
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		var operations map[string]any
		_ = json.Unmarshal([]byte(req.Data()["operations"].(string)), &operations)
		query, _ := operations["query"].(string)
		return strings.HasPrefix(req.Header.Get("Content-Type"), "multipart/form-data") &&
			len(req.Files) == 1 && req.Files[0].Field == "file" && string(req.Files[0].Contents) == "%PDF" &&
			strings.Contains(query, `folder_id: "f1"`) && req.Data()["map"] == `{"file":["variables.file"]}`
	})
}

func TestErrorsRateLimitsAndMissingToken(t *testing.T) {
	client := newApp(t, map[string]string{"AUTENTIQUE_TOKEN": "tok"})
	httpclienttest.New(client).
		Respond("https://api.autentique.com.br/*", httpclienttest.JSON(map[string]any{
			"errors": []any{map[string]any{"message": "Invalid", "extensions": map[string]any{"validation": map[string]any{"signers.0.email": []any{"bad email"}}}}},
		})).
		Respond("https://limited.test/*", httpclienttest.Text("").WithStatus(429).WithHeader("Retry-After", "7"))
	ctx := client.Context()

	var apiErr *autentique.APIError
	_, err := autentique.From(ctx).Me(ctx)
	if !errors.As(err, &apiErr) || apiErr.Message != "Invalid" || apiErr.Validation()["signers.0.email"][0] != "bad email" {
		t.Errorf("err = %v", err)
	}

	var limit *autentique.RateLimitError
	limited := autentique.WithConfig(autentique.Config{Token: "t", URL: "https://limited.test/graphql"})
	if _, err := limited.Me(ctx); !errors.As(err, &limit) || limit.RetryAfter != 7 {
		t.Errorf("err = %v", err)
	}
	if _, err := autentique.WithConfig(autentique.DefaultConfig()).Me(ctx); !errors.Is(err, autentique.ErrMissingToken) {
		t.Errorf("err = %v", err)
	}
}

func TestWebhookSignatureAndEvent(t *testing.T) {
	body := []byte(`{"event":{"id":"evt_1","type":"document.finished","data":{"object":{"id":"doc1"}}}}`)
	mac := hmac.New(sha256.New, []byte("shh"))
	mac.Write(body)
	signature := hex.EncodeToString(mac.Sum(nil))

	if !autentique.VerifyWebhook(body, signature, "shh") || autentique.VerifyWebhook(body, signature, "other") ||
		autentique.VerifyWebhook(body, "zz", "shh") || autentique.VerifyWebhook(body, signature, "") {
		t.Error("signature checks")
	}
	if !autentique.WithConfig(autentique.Config{WebhookSecret: "shh"}).VerifyWebhook(body, signature) {
		t.Error("configured secret")
	}

	event, ok := autentique.ParseWebhook(body)
	if !ok || event.ID() != "evt_1" || event.Type() != "document.finished" || event.Object()["id"] != "doc1" {
		t.Errorf("event = %+v", event)
	}
	if _, ok := autentique.ParseWebhook([]byte(`{}`)); ok {
		t.Error("no event id")
	}
}
