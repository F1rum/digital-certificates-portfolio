package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"coursework/internal/auth"
	"coursework/internal/organizations"
	"coursework/internal/response"
	"coursework/internal/security"
	"coursework/internal/users"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type certificateRepository interface {
	Create(ctx context.Context, certificate Certificate) error
	FindByID(ctx context.Context, id bson.ObjectID) (Certificate, error)
	FindByPublicID(ctx context.Context, publicID string) (Certificate, error)
	FindByOrganizationID(ctx context.Context, organizationID bson.ObjectID) ([]Certificate, error)
	FindByGraduateID(ctx context.Context, graduateID bson.ObjectID) ([]Certificate, error)
	FindPublicByGraduateID(ctx context.Context, graduateID bson.ObjectID) ([]Certificate, error)
	UpdateVisibility(ctx context.Context, id bson.ObjectID, graduateID bson.ObjectID, visible bool) (bool, error)
	Revoke(ctx context.Context, id bson.ObjectID, organizationID bson.ObjectID, revokedAt time.Time) (bool, error)
}

type Handler struct {
	certificateRepo  certificateRepository
	userRepo         *users.Repository
	organizationRepo *organizations.Repository
}

type CreateRequest struct {
	GraduateEmail string `json:"graduateEmail"`
	CourseName    string `json:"courseName"`
}

type PublicCertificateResponse struct {
	PublicID         string     `json:"publicId"`
	GraduateName     string     `json:"graduateName"`
	OrganizationName string     `json:"organizationName"`
	CourseName       string     `json:"courseName"`
	IssuedAt         time.Time  `json:"issuedAt"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	VerifyURL        string     `json:"verifyUrl"`
}

type CertificateResponse struct {
	PublicCertificateResponse

	ID                 string `json:"id"`
	VisibleInPortfolio bool   `json:"visibleInPortfolio"`
}

func NewHandler(
	certificateRepo certificateRepository,
	userRepo *users.Repository,
	organizationRepo *organizations.Repository,
) *Handler {
	return &Handler{
		certificateRepo:  certificateRepo,
		userRepo:         userRepo,
		organizationRepo: organizationRepo,
	}
}

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	data, ok := auth.Current(r)

	if !ok {
		response.Error(w, http.StatusUnauthorized, "Необходима авторизация")
		return
	}

	if data.User.OrganizationID.IsZero() {
		response.Error(w, http.StatusForbidden, "Организация не назначена")
		return
	}

	contentType, _, err := mime.ParseMediaType(
		r.Header.Get("Content-Type"),
	)

	if err != nil || contentType != "application/json" {
		response.Error(w, http.StatusUnsupportedMediaType, "Ожидается JSON")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8192)

	var req CreateRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "Некорректные данные")
		return
	}

	if err := decoder.Decode(new(any)); err != io.EOF {
		response.Error(w, http.StatusBadRequest, "Некорректные данные")
		return
	}

	req.GraduateEmail = users.NormalizeEmail(req.GraduateEmail)
	req.CourseName = strings.TrimSpace(req.CourseName)

	if req.GraduateEmail == "" || len(req.GraduateEmail) > 254 {
		response.Error(w, http.StatusBadRequest, "Укажите email выпускника")
		return
	}

	if req.CourseName == "" || utf8.RuneCountInString(req.CourseName) > 200 {
		response.Error(w, http.StatusBadRequest, "Укажите корректное название курса")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	graduate, err := h.userRepo.FindByEmail(ctx, req.GraduateEmail)

	if errors.Is(err, mongo.ErrNoDocuments) {
		response.Error(w, http.StatusNotFound, "Выпускник не найден")
		return
	}

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка поиска выпускника")
		return
	}

	if graduate.Role != users.RoleGraduate {
		response.Error(w, http.StatusBadRequest, "Получатель не является выпускником")
		return
	}

	organization, err := h.organizationRepo.FindByID(
		ctx,
		data.User.OrganizationID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения организации")
		return
	}

	publicID, err := security.GenerateToken()
	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка генерации кода")
		return
	}

	certificate := Certificate{
		ID:                 bson.NewObjectID(),
		PublicID:           publicID,
		OrganizationID:     organization.ID,
		IssuerID:           data.User.ID,
		GraduateID:         graduate.ID,
		CourseName:         req.CourseName,
		IssuedAt:           time.Now().UTC(),
		Status:             StatusActive,
		VisibleInPortfolio: false,
	}

	if err := h.certificateRepo.Create(ctx, certificate); err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка выдачи сертификата")
		return
	}

	result := CertificateResponse{
		PublicCertificateResponse: MakePublicResponse(
			certificate,
			graduate.FullName,
			organization.Name,
		),
		ID:                 certificate.ID.Hex(),
		VisibleInPortfolio: certificate.VisibleInPortfolio,
	}

	response.JSON(w, http.StatusCreated, result)
}

func (h *Handler) ListByOrganization(
	w http.ResponseWriter,
	r *http.Request,
) {
	data, ok := auth.Current(r)

	if !ok {
		response.Error(w, http.StatusUnauthorized, "Необходима авторизация")
		return
	}

	if data.User.OrganizationID.IsZero() {
		response.Error(w, http.StatusForbidden, "Организация не назначена")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	items, err := h.certificateRepo.FindByOrganizationID(
		ctx,
		data.User.OrganizationID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения сертификатов")
		return
	}

	organization, err := h.organizationRepo.FindByID(
		ctx,
		data.User.OrganizationID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения организации")
		return
	}

	result := make([]CertificateResponse, 0, len(items))

	for _, certificate := range items {
		graduate, err := h.userRepo.FindByID(
			ctx,
			certificate.GraduateID,
		)

		if err != nil {
			response.Error(w, http.StatusInternalServerError, "Ошибка получения выпускника")
			return
		}

		result = append(result, CertificateResponse{
			PublicCertificateResponse: MakePublicResponse(
				certificate,
				graduate.FullName,
				organization.Name,
			),
			ID:                 certificate.ID.Hex(),
			VisibleInPortfolio: certificate.VisibleInPortfolio,
		})
	}

	response.JSON(w, http.StatusOK, result)
}

func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	publicID := chi.URLParam(r, "code")

	if len(publicID) != 64 {
		response.Error(w, http.StatusNotFound, "Сертификат не найден")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	certificate, err := h.certificateRepo.FindByPublicID(
		ctx,
		publicID,
	)

	if errors.Is(err, mongo.ErrNoDocuments) {
		response.Error(w, http.StatusNotFound, "Сертификат не найден")
		return
	}

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения сертификата")
		return
	}

	graduate, err := h.userRepo.FindByID(
		ctx,
		certificate.GraduateID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения выпускника")
		return
	}

	organization, err := h.organizationRepo.FindByID(
		ctx,
		certificate.OrganizationID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения организации")
		return
	}

	result := MakePublicResponse(
		certificate,
		graduate.FullName,
		organization.Name,
	)

	response.JSON(w, http.StatusOK, result)
}

func MakePublicResponse(
	certificate Certificate,
	graduateName string,
	organizationName string,
) PublicCertificateResponse {
	return PublicCertificateResponse{
		PublicID:         certificate.PublicID,
		GraduateName:     graduateName,
		OrganizationName: organizationName,
		CourseName:       certificate.CourseName,
		IssuedAt:         certificate.IssuedAt,
		Status:           certificate.Status,
		RevokedAt:        certificate.RevokedAt,
		VerifyURL:        "/verify/" + certificate.PublicID,
	}
}
