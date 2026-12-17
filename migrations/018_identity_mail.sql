-- An identity also stores the email address that its directory has for the
-- person, in lower case. Where no security identifier links a person's two
-- accounts and their user principal names differ, the address is what the
-- two directories have in common: the address of the Active Directory
-- account is the address, or the user principal name, of the Entra ID
-- account. A lookup by address reads this index, as the lookups by the
-- other two values read theirs.
ALTER TABLE user_identity ADD COLUMN mail TEXT NOT NULL DEFAULT '';
CREATE INDEX user_identity_mail ON user_identity (mail) WHERE mail <> '';
