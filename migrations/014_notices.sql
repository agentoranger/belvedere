-- Notifications: who is notified, and of what.

-- The email address of a site's front desk. It is notified of a guest whose
-- named host matches none of the site's people exactly. Empty if the site
-- has none.
ALTER TABLE site ADD COLUMN desk_mail TEXT NOT NULL DEFAULT '';

-- When the person a Host picked was sent the message that a guest is
-- scheduled for them, or when their address rejected it. Empty until then,
-- and for an entry whose person has no address.
ALTER TABLE expected_guest ADD COLUMN host_told TEXT NOT NULL DEFAULT '';

-- The recipients of an arrival notification: the person a Host picked for a
-- guest who then checked in, as stored in the expected guest entry, and the
-- user who entered the guest. The check-in that uses up the entry writes
-- this row in the same transaction. The row is not part of the record and
-- not in the hash chain. It is deleted a day after the check-in, because
-- nobody is notified of an arrival that old.
CREATE TABLE visit_person (
  visit_id   TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  mail       TEXT NOT NULL DEFAULT '',
  upn        TEXT NOT NULL DEFAULT '',
  entra      TEXT NOT NULL DEFAULT '',
  entered_by TEXT NOT NULL DEFAULT '',
  at         TEXT NOT NULL
) STRICT, WITHOUT ROWID;
