package repository

import (
	"context"
	"database/sql"

	"github.com/nikonor/path/entity"

	"github.com/txix-open/isp-kit/db"
	"github.com/txix-open/isp-kit/db/query"
	"github.com/txix-open/isp-kit/errors"
	"github.com/txix-open/isp-kit/metrics/sql_metrics"
)

type User struct {
	db db.DB
}

func NewUser(db db.DB) User {
	return User{
		db: db,
	}
}

func (r User) Upsert(ctx context.Context, provider string, subject string) (*entity.User, error) {
	ctx = sql_metrics.OperationLabelToContext(ctx, "User.Upsert")

	query, args, err := query.New().
		Insert("app_user").
		Columns("provider", "subject").
		Values(provider, subject).
		Suffix("ON CONFLICT (provider, subject) DO UPDATE SET last_login_at = now() " +
			"RETURNING id, provider, subject, created_at, last_login_at").
		ToSql()
	if err != nil {
		return nil, errors.WithMessage(err, "build query")
	}

	u := entity.User{}
	err = r.db.SelectRow(ctx, &u, query, args...)
	if err != nil {
		return nil, errors.WithMessagef(err, "select row: %s", query)
	}

	return &u, nil
}

func (r User) Get(ctx context.Context, id string) (*entity.User, error) {
	ctx = sql_metrics.OperationLabelToContext(ctx, "User.Get")

	query, args, err := query.New().
		Select("id", "provider", "subject", "created_at", "last_login_at").
		From("app_user").
		Where("id = $1", id).
		ToSql()
	if err != nil {
		return nil, errors.WithMessage(err, "build query")
	}

	u := entity.User{}
	err = r.db.SelectRow(ctx, &u, query, args...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, entity.ErrUserNotFound
	}
	if err != nil {
		return nil, errors.WithMessagef(err, "select row: %s", query)
	}

	return &u, nil
}
