package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"coursework/internal/auth"
	"coursework/internal/response"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type VisibilityRequest struct {
	VisibleInPortfolio *bool `json:"visibleInPortfolio"`
}

func (h *Handler) ListByGraduate(
	w http.ResponseWriter,
	r *http.Request,
) {
	data, ok := auth.Current(r)

	if !ok {
		response.Error(w, http.StatusUnauthorized, "Необходима авторизация")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	items, err := h.certificateRepo.FindByGraduateID(
		ctx,
		data.User.ID,
	)

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения сертификатов")
		return
	}

	result := make([]CertificateResponse, 0, len(items))

	for _, certificate := range items {
		organization, err := h.organizationRepo.FindByID(
			ctx,
			certificate.OrganizationID,
		)

		if err != nil {
			response.Error(w, http.StatusInternalServerError, "Ошибка получения организации")
			return
		}

		result = append(result, CertificateResponse{
			PublicCertificateResponse: MakePublicResponse(
				certificate,
				data.User.FullName,
				organization.Name,
			),
			ID:                 certificate.ID.Hex(),
			VisibleInPortfolio: certificate.VisibleInPortfolio,
		})
	}

	response.JSON(w, http.StatusOK, result)
}

func (h *Handler) UpdateVisibility(
	w http.ResponseWriter,
	r *http.Request,
) {
	data, ok := auth.Current(r)

	if !ok {
		response.Error(w, http.StatusUnauthorized, "Необходима авторизация")
		return
	}

	id, err := bson.ObjectIDFromHex(chi.URLParam(r, "id"))
	if err != nil {
		response.Error(w, http.StatusBadRequest, "Некорректный ID сертификата")
		return
	}

	contentType, _, err := mime.ParseMediaType(
		r.Header.Get("Content-Type"),
	)

	if err != nil || contentType != "application/json" {
		response.Error(w, http.StatusUnsupportedMediaType, "Ожидается JSON")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	var req VisibilityRequest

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

	if req.VisibleInPortfolio == nil {
		response.Error(w, http.StatusBadRequest, "Укажите видимость сертификата")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	certificate, err := h.certificateRepo.FindByID(ctx, id)

	if errors.Is(err, mongo.ErrNoDocuments) {
		response.Error(w, http.StatusNotFound, "Сертификат не найден")
		return
	}

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка получения сертификата")
		return
	}

	if certificate.GraduateID != data.User.ID {
		response.Error(w, http.StatusForbidden, "Недостаточно прав")
		return
	}

	if *req.VisibleInPortfolio && certificate.Status == StatusRevoked {
		response.Error(w, http.StatusConflict, "Нельзя опубликовать отозванный сертификат")
		return
	}

	updated, err := h.certificateRepo.UpdateVisibility(
		ctx,
		id,
		data.User.ID,
		*req.VisibleInPortfolio,
	)

	if errors.Is(err, ErrCertificateRevoked) {
		response.Error(w, http.StatusConflict, "Нельзя опубликовать отозванный сертификат")
		return
	}

	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Ошибка изменения видимости")
		return
	}

	if !updated {
		response.Error(w, http.StatusNotFound, "Сертификат не найден")
		return
	}

	response.JSON(w, http.StatusOK, map[string]bool{
		"visibleInPortfolio": *req.VisibleInPortfolio,
	})
}
