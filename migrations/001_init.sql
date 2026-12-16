-- The initial schema. Migrations only add to the schema: a later migration
-- never renames, drops or changes the type of anything defined here.

-- Every NDA text ever published. Each visit references the text the guest
-- agreed to.
CREATE TABLE nda_version (
  id           INTEGER PRIMARY KEY,
  body         TEXT NOT NULL,
  body_sha256  TEXT NOT NULL,
  published_at TEXT NOT NULL,
  published_by TEXT NOT NULL
) STRICT;

-- Enrolled tablets. An Administrator creates a row with a one-time code. The
-- tablet exchanges the code for a token, and only the token's hash is stored.
CREATE TABLE kiosk (
  id              INTEGER PRIMARY KEY,
  site            TEXT NOT NULL,
  label           TEXT NOT NULL,
  code_hash       TEXT,
  code_expires_at TEXT,
  token_hash      TEXT,
  created_at      TEXT NOT NULL,
  enrolled_at     TEXT,
  revoked_at      TEXT
) STRICT;

CREATE UNIQUE INDEX kiosk_token ON kiosk (token_hash) WHERE token_hash IS NOT NULL;
CREATE UNIQUE INDEX kiosk_code ON kiosk (code_hash) WHERE code_hash IS NOT NULL;

-- The personal data of one visit: written once at check-in and deleted once
-- by the retention purge. The salt is deleted with it.
CREATE TABLE visitor_detail (
  visit_id  TEXT PRIMARY KEY,
  salt      TEXT NOT NULL,
  name      TEXT NOT NULL,
  company   TEXT NOT NULL,
  email     TEXT,
  host      TEXT NOT NULL,
  purpose   TEXT NOT NULL,
  us_person INTEGER NOT NULL CHECK (us_person IN (0, 1))
) STRICT, WITHOUT ROWID;

-- The append-only log. A visit consists of its events. The canonical
-- serialization (internal/visit/canonical.go) writes prev_hash first, then
-- the columns from seq to replaced_head in the order they have here.
CREATE TABLE event (
  seq            INTEGER PRIMARY KEY,
  visit_id       TEXT,
  type           TEXT NOT NULL,
  site           TEXT,
  kiosk_id       INTEGER,
  at             TEXT NOT NULL,
  nda_version_id INTEGER,
  detail_digest  TEXT,
  replaced_head  TEXT,
  prev_hash      TEXT NOT NULL,
  row_hash       TEXT NOT NULL
) STRICT;

-- One check-in per visit id. This index makes a repeated check-in harmless.
CREATE UNIQUE INDEX event_check_in ON event (visit_id) WHERE type = 'check_in';
CREATE INDEX event_visit ON event (visit_id, seq);

-- Sessions of signed-in admins. They hold no visit history.
CREATE TABLE admin_session (
  id_hash      TEXT PRIMARY KEY,
  user         TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER event_no_update BEFORE UPDATE ON event
BEGIN
  SELECT RAISE(ABORT, 'event is append-only');
END;

CREATE TRIGGER event_no_delete BEFORE DELETE ON event
BEGIN
  SELECT RAISE(ABORT, 'event is append-only');
END;

CREATE TRIGGER nda_version_no_update BEFORE UPDATE ON nda_version
BEGIN
  SELECT RAISE(ABORT, 'nda_version is append-only');
END;

CREATE TRIGGER nda_version_no_delete BEFORE DELETE ON nda_version
BEGIN
  SELECT RAISE(ABORT, 'nda_version is append-only');
END;

CREATE TRIGGER visitor_detail_no_update BEFORE UPDATE ON visitor_detail
BEGIN
  SELECT RAISE(ABORT, 'visitor_detail is written once');
END;
