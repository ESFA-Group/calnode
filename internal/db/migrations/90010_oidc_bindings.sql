-- +goose Up
CREATE TABLE oidc_bindings (
    issuer  TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id)
);

ALTER TABLE sessions ADD COLUMN oidc INTEGER NOT NULL DEFAULT 0 CHECK (oidc IN (0, 1));

-- +goose Down
DELETE FROM sessions WHERE oidc = 1;
ALTER TABLE sessions DROP COLUMN oidc;
DROP TABLE oidc_bindings;
