-- A person of a directory is one row of user, however many directories
-- know them: each directory's own lasting name for the person is an
-- identity of that row. Active Directory's is the entry's objectGUID, Entra
-- ID's the subject of its token. An identity also keeps what ties the two
-- directories together: the name the person signs in with there, their user
-- principal name in lower case, and the security identifier of their
-- account in Active Directory, which Entra ID repeats for an account it
-- was synchronized from. A local account has no identity and is never
-- anybody else's row.
--
-- user.source and user.subject stay as the row was made with them: they say
-- whether an account is local, and an older binary finds a person by them.
-- user.sign_in is read no longer.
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

-- The source a session was signed in through. A person of two directories
-- typed a password for one and none for the other, and what the pages offer
-- an account that signs in with a password follows the session. Empty for a
-- session from before this column, which is its user's own source.
ALTER TABLE admin_session ADD COLUMN source TEXT NOT NULL DEFAULT '';
