package certificates

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var ErrCertificateRevoked = errors.New("certificate is revoked")

type Repository struct {
	collection *mongo.Collection
}

func NewRepository(db *mongo.Database) *Repository {
	return &Repository{
		collection: db.Collection("certificates"),
	}
}

func (r *Repository) Create(
	ctx context.Context,
	certificate Certificate,
) error {
	_, err := r.collection.InsertOne(ctx, certificate)

	return err
}

func (r *Repository) FindByID(
	ctx context.Context,
	id bson.ObjectID,
) (Certificate, error) {
	var certificate Certificate

	err := r.collection.FindOne(ctx, bson.M{
		"_id": id,
	}).Decode(&certificate)

	return certificate, err
}

func (r *Repository) FindByPublicID(
	ctx context.Context,
	publicID string,
) (Certificate, error) {
	var certificate Certificate

	err := r.collection.FindOne(ctx, bson.M{
		"publicId": publicID,
	}).Decode(&certificate)

	return certificate, err
}

func (r *Repository) FindByOrganizationID(
	ctx context.Context,
	organizationID bson.ObjectID,
) ([]Certificate, error) {
	filter := bson.M{
		"organizationId": organizationID,
	}

	return r.findAll(ctx, filter)
}

func (r *Repository) FindByGraduateID(
	ctx context.Context,
	graduateID bson.ObjectID,
) ([]Certificate, error) {
	filter := bson.M{
		"graduateId": graduateID,
	}

	return r.findAll(ctx, filter)
}

func (r *Repository) FindPublicByGraduateID(
	ctx context.Context,
	graduateID bson.ObjectID,
) ([]Certificate, error) {
	filter := bson.M{
		"graduateId":         graduateID,
		"status":             StatusActive,
		"visibleInPortfolio": true,
	}

	return r.findAll(ctx, filter)
}

func (r *Repository) UpdateVisibility(
	ctx context.Context,
	id bson.ObjectID,
	graduateID bson.ObjectID,
	visible bool,
) (bool, error) {
	filter := bson.M{
		"_id":        id,
		"graduateId": graduateID,
	}
	if visible {
		filter["status"] = StatusActive
	}

	update := bson.M{
		"$set": bson.M{
			"visibleInPortfolio": visible,
		},
	}

	result, err := r.collection.UpdateOne(ctx, filter, update)
	if err != nil {
		return false, err
	}
	if result.MatchedCount > 0 {
		return true, nil
	}

	if !visible {
		return false, nil
	}

	var cert Certificate
	err = r.collection.FindOne(ctx, bson.M{
		"_id":        id,
		"graduateId": graduateID,
	}).Decode(&cert)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if cert.Status == StatusRevoked {
		return false, ErrCertificateRevoked
	}

	return false, nil
}

func (r *Repository) findAll(
	ctx context.Context,
	filter bson.M,
) ([]Certificate, error) {
	opts := options.Find().SetSort(bson.D{
		{Key: "issuedAt", Value: -1},
	})

	cursor, err := r.collection.Find(ctx, filter, opts)
	if err != nil {
		return nil, err
	}

	defer cursor.Close(ctx)

	result := make([]Certificate, 0)

	if err := cursor.All(ctx, &result); err != nil {
		return nil, err
	}

	return result, nil
}

func (r *Repository) Revoke(
	ctx context.Context,
	id bson.ObjectID,
	organizationID bson.ObjectID,
	revokedAt time.Time,
) (bool, error) {
	filter := bson.M{
		"_id":            id,
		"organizationId": organizationID,
		"status":         StatusActive,
	}

	update := bson.M{
		"$set": bson.M{
			"status":    StatusRevoked,
			"revokedAt": revokedAt,
		},
	}

	result, err := r.collection.UpdateOne(ctx, filter, update)
	if err != nil {
		return false, err
	}

	return result.ModifiedCount > 0, nil
}
