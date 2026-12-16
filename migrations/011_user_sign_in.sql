-- The sign-in name of an account from a sign-in source, in addition to its
-- display name: a directory entry's sAMAccountName, or the sign-in name of
-- an Entra ID token. The Users page shows it to distinguish two people with
-- the same name. Empty for a local account, whose subject is its sign-in
-- name, and for an account its source has not reported on since this
-- column was added.
ALTER TABLE user ADD COLUMN sign_in TEXT NOT NULL DEFAULT '';
