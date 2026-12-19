-- The account of one of a site's people: the user whose identity the
-- person's directory entry is. A person whom both directories list under
-- different names is one row of a site's people when both entries are
-- identities of one user, however the two were linked, and a Host assigned
-- to the site is that row, not a second person beside it. The account is
-- found as the directory sync finds it: the identity in Entra ID with the
-- person's object ID, otherwise the identity with the person's user
-- principal name, otherwise the Active Directory identity that the key of
-- a person without one names. NULL where the person has no account.
ALTER TABLE site_person ADD COLUMN user_id INTEGER REFERENCES user (id) ON DELETE SET NULL;

-- The people of a site that are linked to an account are read by the
-- account: to leave out a Host who is one of them, to keep the link when
-- two rows of one person are joined, and for the removal of an account.
CREATE INDEX site_person_user ON site_person (user_id, site) WHERE user_id IS NOT NULL;

-- The people that a sync stored before this migration have their accounts
-- from now on, before the next sync, so that a Host who is one of them is
-- still listed once.
UPDATE site_person SET user_id = COALESCE(
  (SELECT i.user_id FROM user_identity i WHERE i.source = 'oidc' AND i.subject = site_person.entra AND site_person.entra <> ''),
  (SELECT i.user_id FROM user_identity i WHERE i.upn = site_person.person AND i.upn <> '' AND site_person.upn <> '' ORDER BY i.source LIMIT 1),
  (SELECT i.user_id FROM user_identity i WHERE i.source = 'ldap' AND i.subject = substr(site_person.person, 6) AND substr(site_person.person, 1, 5) = 'ldap:'));
