package certificates

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"coursework/internal/auth"
	"coursework/internal/sessions"
	"coursework/internal/users"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type fakeCertificateRepo struct {
	cert         Certificate
	findErr      error
	updateCalled bool
	updateResult bool
	updateErr    error
}

func (f *fakeCertificateRepo) Create(_ context.Context, _ Certificate) error {
	return nil
}

func (f *fakeCertificateRepo) FindByID(_ context.Context, _ bson.ObjectID) (Certificate, error) {
	if f.findErr != nil {
		return Certificate{}, f.findErr
	}
	return f.cert, nil
}

func (f *fakeCertificateRepo) FindByPublicID(_ context.Context, _ string) (Certificate, error) {
	return Certificate{}, nil
}

func (f *fakeCertificateRepo) FindByOrganizationID(_ context.Context, _ bson.ObjectID) ([]Certificate, error) {
	return nil, nil
}

func (f *fakeCertificateRepo) FindByGraduateID(_ context.Context, _ bson.ObjectID) ([]Certificate, error) {
	return nil, nil
}

func (f *fakeCertificateRepo) FindPublicByGraduateID(_ context.Context, _ bson.ObjectID) ([]Certificate, error) {
	return nil, nil
}

func (f *fakeCertificateRepo) UpdateVisibility(
	_ context.Context,
	_ bson.ObjectID,
	_ bson.ObjectID,
	visible bool,
) (bool, error) {
	f.updateCalled = true
	if f.updateErr != nil {
		return false, f.updateErr
	}
	f.cert.VisibleInPortfolio = visible
	return f.updateResult, nil
}

func (f *fakeCertificateRepo) Revoke(_ context.Context, _ bson.ObjectID, _ bson.ObjectID, _ time.Time) (bool, error) {
	return false, nil
}

func TestUpdateVisibility_RevokedCertificateForbidden(t *testing.T) {
	graduateID := bson.NewObjectID()
	certID := bson.NewObjectID()

	repo := &fakeCertificateRepo{
		cert: Certificate{
			ID:                 certID,
			GraduateID:         graduateID,
			Status:             StatusRevoked,
			VisibleInPortfolio: false,
		},
		updateResult: true,
	}

	h := NewHandler(repo, nil, nil)

	visible := true
	body, err := json.Marshal(VisibilityRequest{VisibleInPortfolio: &visible})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}

	req := httptest.NewRequest(
		http.MethodPatch,
		"/me/certificates/"+certID.Hex()+"/visibility",
		bytes.NewReader(body),
	)
	req.Header.Set("Content-Type", "application/json")

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", certID.Hex())
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	req = req.WithContext(auth.ContextWithUser(
		req.Context(),
		users.User{ID: graduateID},
		sessions.Session{},
	))

	rec := httptest.NewRecorder()
	h.UpdateVisibility(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected %d, got %d; body=%s", http.StatusConflict, rec.Code, rec.Body.String())
	}
	if repo.updateCalled {
		t.Fatal("UpdateVisibility must not be called for revoked certificate")
	}
	if repo.cert.VisibleInPortfolio {
		t.Fatal("revoked certificate must remain hidden")
	}
}
