-- +goose Up
ALTER TABLE sessions ADD COLUMN oidc_logout_enc TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE sessions DROP COLUMN oidc_logout_enc;
