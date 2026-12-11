package autentique

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"
)

// DocumentStatus is derived from the stored signatures.
type DocumentStatus string

const (
	StatusPending  DocumentStatus = "pending"
	StatusSigned   DocumentStatus = "signed"
	StatusRejected DocumentStatus = "rejected"
)

// Document is an Autentique document kept in the database. Write it with [StoreDocument]. Deleted
// documents keep their row, with DeletedAt set: read through [Documents] to leave them out.
type Document struct {
	ID           int64  `json:"id"`
	AutentiqueID string `json:"autentique_id" db:"autentique_id"`
	// DocumentableType and DocumentableID point at the app's model the document belongs to.
	DocumentableType *string          `json:"documentable_type"`
	DocumentableID   *string          `json:"documentable_id" db:"documentable_id"`
	Name             *string          `json:"name"`
	Status           DocumentStatus   `json:"status" db:",default"`
	Sandbox          bool             `json:"sandbox"`
	OriginalURL      *string          `json:"original_url" db:"original_url"`
	SignedURL        *string          `json:"signed_url" db:"signed_url"`
	SignaturesCount  int              `json:"signatures_count"`
	SignedCount      int              `json:"signed_count"`
	RejectedCount    int              `json:"rejected_count"`
	FinishedAt       *time.Time       `json:"finished_at"`
	Payload          *db.JSON[Object] `json:"payload"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
	DeletedAt        *time.Time       `json:"deleted_at"`
}

func (Document) TableName() string { return "autentique_documents" }

// IsSigned reports whether every signature was given.
func (d Document) IsSigned() bool { return d.Status == StatusSigned }

// IsRejected reports whether a signer rejected the document.
func (d Document) IsRejected() bool { return d.Status == StatusRejected }

// Signatures are the document's stored signatures.
func (d Document) Signatures(ctx context.Context) ([]Signature, error) {
	return model.Query[Signature]().WhereEq("document_id", d.ID).OrderBy("id").Get(ctx)
}

// Documents queries the documents that weren't deleted.
func Documents() *model.Builder[Document] {
	return model.Query[Document]().WhereNull("deleted_at")
}

// DocumentsFor queries the documents linked to one of the app's models, e.g.
// DocumentsFor(model.MorphName[models.User](), "42").
func DocumentsFor(documentableType, documentableID string) *model.Builder[Document] {
	return Documents().WhereEq("documentable_type", documentableType).WhereEq("documentable_id", documentableID)
}

// Signature is one signer of a stored document.
type Signature struct {
	ID         int64            `json:"id"`
	DocumentID int64            `json:"document_id"`
	PublicID   string           `json:"public_id"`
	Name       *string          `json:"name"`
	Email      *string          `json:"email"`
	Phone      *string          `json:"phone"`
	Action     *string          `json:"action"`
	Link       *string          `json:"link"`
	ViewedAt   *time.Time       `json:"viewed_at"`
	SignedAt   *time.Time       `json:"signed_at"`
	RejectedAt *time.Time       `json:"rejected_at"`
	Payload    *db.JSON[Object] `json:"payload"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

func (Signature) TableName() string { return "autentique_signatures" }

// WebhookCall is one received webhook. EventID is unique, so a redelivery isn't processed twice.
type WebhookCall struct {
	ID          int64           `json:"id"`
	EventID     string          `json:"event_id"`
	Type        string          `json:"type"`
	Payload     db.JSON[Object] `json:"payload"`
	ProcessedAt *time.Time      `json:"processed_at"`
	Exception   *string         `json:"exception"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

func (WebhookCall) TableName() string { return "autentique_webhook_calls" }

// Migrations creates the autentique_* tables; Register adds them.
var Migrations = []db.Migration{{Name: "2026_12_11_000000_create_autentique_tables", Run: func(ctx context.Context) error {
	if err := schema.Create(ctx, "autentique_documents", func(t *schema.Blueprint) {
		t.ID()
		t.String("autentique_id").Unique()
		// String keys, so the linked model can use int, UUID or ULID ids.
		t.String("documentable_type").Nullable()
		t.String("documentable_id").Nullable()
		t.String("name").Nullable()
		t.String("status").Length(20).Default("pending").Index()
		t.Boolean("sandbox").Default(false)
		t.Text("original_url").Nullable()
		t.Text("signed_url").Nullable()
		t.Integer("signatures_count").Default(0)
		t.Integer("signed_count").Default(0)
		t.Integer("rejected_count").Default(0)
		t.Timestamp("finished_at").Nullable()
		t.JSON("payload").Nullable()
		t.Timestamps()
		t.SoftDeletes()
		t.Index("documentable_type", "documentable_id")
	}); err != nil {
		return err
	}
	if err := schema.Create(ctx, "autentique_signatures", func(t *schema.Blueprint) {
		t.ID()
		t.ForeignID("document_id").References("autentique_documents").CascadeOnDelete()
		t.String("public_id").Unique()
		t.String("name").Nullable()
		t.String("email").Nullable()
		t.String("phone").Nullable()
		t.String("action").Length(40).Nullable()
		t.String("link").Nullable()
		t.Timestamp("viewed_at").Nullable()
		t.Timestamp("signed_at").Nullable()
		t.Timestamp("rejected_at").Nullable()
		t.JSON("payload").Nullable()
		t.Timestamps()
	}); err != nil {
		return err
	}
	return schema.Create(ctx, "autentique_webhook_calls", func(t *schema.Blueprint) {
		t.ID()
		t.String("event_id").Unique()
		t.String("type").Index()
		t.JSON("payload")
		t.Timestamp("processed_at").Nullable()
		t.Text("exception").Nullable()
		t.Timestamps()
	})
}}}

// StoreDocument upserts a document, as returned by the API or sent by a webhook, with its
// signatures. Fields the payload doesn't carry keep their stored value. documentableType and
// documentableID link it to one of the app's models; leave them "" to keep the current link.
func StoreDocument(ctx context.Context, data Object, documentableType, documentableID string) (Document, error) {
	id, _ := data["id"].(string)
	if id == "" {
		return Document{}, errors.New("autentique: the document has no id")
	}
	values := db.Values{"payload": db.NewJSON(data)}
	files, _ := data["files"].(Object)
	setText(values, "name", data["name"])
	setText(values, "original_url", files["original"])
	setText(values, "signed_url", files["signed"])
	if sandbox, ok := data["sandbox"]; ok {
		values["sandbox"] = sandbox == true
	}
	if documentableType != "" {
		values["documentable_type"], values["documentable_id"] = documentableType, documentableID
	}

	var document Document
	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		document, _, err = model.UpdateOrCreate[Document](ctx, db.Values{"autentique_id": id}, values)
		if err != nil {
			return err
		}
		signatures, _ := data["signatures"].([]any)
		for _, item := range signatures {
			signature, _ := item.(Object)
			if err := storeSignature(ctx, document, signature); err != nil {
				return err
			}
		}
		return document.RefreshStatus(ctx)
	})
	return document, err
}

// RefreshStatus recounts the stored signatures and derives Status and FinishedAt from them.
func (d *Document) RefreshStatus(ctx context.Context) error {
	signatures, err := d.Signatures(ctx)
	if err != nil {
		return err
	}
	signed, rejected := 0, 0
	for _, s := range signatures {
		if s.SignedAt != nil {
			signed++
		}
		if s.RejectedAt != nil {
			rejected++
		}
	}
	values := db.Values{"signatures_count": len(signatures), "signed_count": signed, "rejected_count": rejected, "status": StatusPending}
	switch {
	case rejected > 0:
		values["status"] = StatusRejected
	// FinishedAt is set by document.finished, which Autentique sends when every step is done.
	case d.FinishedAt != nil, len(signatures) > 0 && signed == len(signatures):
		values["status"] = StatusSigned
		if d.FinishedAt == nil {
			values["finished_at"] = date.Now(ctx)
		}
	}
	return model.Update(ctx, d, values)
}

// storeSignature reads the API shape (action { name }, signed { created_at }) and the webhook
// shape (user { ... }, action: "Sign", signed: "2025-...").
func storeSignature(ctx context.Context, document Document, data Object) error {
	publicID, _ := data["public_id"].(string)
	if publicID == "" {
		return errors.New("autentique: the signature has no public_id")
	}
	values := db.Values{"document_id": document.ID, "payload": db.NewJSON(data)}
	user, _ := data["user"].(Object)
	for _, field := range []string{"name", "email", "phone"} {
		setText(values, field, user[field])
		setText(values, field, data[field])
	}
	setText(values, "action", data["action"])
	if action, ok := data["action"].(Object); ok {
		setText(values, "action", action["name"])
	}
	if link, ok := data["link"].(Object); ok {
		setText(values, "link", link["short_link"])
	}
	for _, event := range []string{"viewed", "signed", "rejected"} {
		if value, ok := data[event]; ok {
			at, err := timestamp(value)
			if err != nil {
				return err
			}
			values[event+"_at"] = at
		}
	}
	_, _, err := model.UpdateOrCreate[Signature](ctx, db.Values{"public_id": publicID}, values)
	return err
}

// setText sets column only when the payload carries the value.
func setText(values db.Values, column string, value any) {
	if text, ok := value.(string); ok {
		values[column] = text
	}
}

func timestamp(value any) (*time.Time, error) {
	if object, ok := value.(Object); ok {
		value = object["created_at"]
	}
	text, _ := value.(string)
	if text == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateTime, "2006-01-02T15:04:05"} {
		if at, err := time.Parse(layout, text); err == nil {
			at = at.UTC()
			return &at, nil
		}
	}
	return nil, fmt.Errorf("autentique: unknown date %q", text)
}
