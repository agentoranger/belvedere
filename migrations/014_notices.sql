-- Who is told, and of what.

-- The address of a site's front desk: who is told of a guest whose person
-- visited is nobody the site knows by exactly that name. Empty where the
-- site has none.
ALTER TABLE site ADD COLUMN desk_mail TEXT NOT NULL DEFAULT '';

-- When the person a Host picked was sent the message that a guest is
-- scheduled for them, or when their address was refused it. Empty until
-- then, and for an entry whose person visited has no address.
ALTER TABLE expected_guest ADD COLUMN host_told TEXT NOT NULL DEFAULT '';

-- The person a Host picked for a guest who then checked in, as the entry
-- held them, with who entered the guest: whom the arrival is told to. The
-- check-in that uses an entry up writes the row in its own transaction. It
-- is not part of the record and not in the chain, and it is removed a day
-- after the check-in: an arrival that old is told to nobody.
CREATE TABLE visit_person (
  visit_id   TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  mail       TEXT NOT NULL DEFAULT '',
  upn        TEXT NOT NULL DEFAULT '',
  entra      TEXT NOT NULL DEFAULT '',
  entered_by TEXT NOT NULL DEFAULT '',
  at         TEXT NOT NULL
) STRICT, WITHOUT ROWID;
