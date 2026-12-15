-- The name an account of a sign-in source signs in with, beside the name it
-- is called by: a directory entry's sAMAccountName, the sign-in name of an
-- Entra ID token. The Users page shows it, which tells two people of one
-- name apart. Empty for a local account, whose subject is that name, and
-- for an account its source has not been asked about since this column
-- came.
ALTER TABLE user ADD COLUMN sign_in TEXT NOT NULL DEFAULT '';
