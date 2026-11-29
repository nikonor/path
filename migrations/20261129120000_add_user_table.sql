-- +goose Up
CREATE TABLE app_user
(
    id            uuid PRIMARY KEY     DEFAULT gen_random_uuid(),
    provider      text        NOT NULL,
    subject       text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, subject)
);

-- +goose Down
DROP TABLE app_user;
