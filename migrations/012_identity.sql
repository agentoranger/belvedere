-- A directory person is one user row, however many directories contain
-- them. Each directory's stable identifier for the person is an identity of
-- that row: the entry's objectGUID in Active Directory, the object ID in
-- Entra ID. (Releases before v0.17.0 stored the token subject instead, which
-- the person's next sign-in replaces.) An identity also stores the values
-- that link the two directories: the person's sign-in name in that
-- directory, their user principal name in lower case, and the security
-- identifier of their Active Directory account, which Entra ID repeats for
-- an account synchronized from Active Directory. A local account has no
-- identity and is never merged with another person's row.
--
-- user.source and user.subject are those of an identity the row has, at
-- first the one it was created with. They show whether an account is local,
-- and an older binary looks up a person by them. user.sign_in is no longer
-- read.
CREATE TABLE user_identity (
  source  TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES user (id) ON DELETE CASCADE,
  sign_in TEXT NOT NULL DEFAULT '',
  upn     TEXT NOT NULL DEFAULT '',
  sid     TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (source, subject)
) STRICT, WITHOUT ROWID;

CREATE INDEX user_identity_user ON user_identity (user_id);

INSERT INTO user_identity (source, subject, user_id, sign_in)
  SELECT source, subject, id, sign_in FROM user WHERE source <> 'local';

-- The source through which a session signed in. A person in both
-- directories signs in with a password through one and without a password
-- through the other. The pages decide by the session's source whether to
-- offer the options of an account that signs in with a password. Empty for
-- a session created before this column, which is no longer valid for
-- sign-in.
ALTER TABLE admin_session ADD COLUMN source TEXT NOT NULL DEFAULT '';
