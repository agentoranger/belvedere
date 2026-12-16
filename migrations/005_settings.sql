-- The sites, which an Administrator manages on the Sites page. A site is a
-- building. A row holds its code (which visits, tablets and a Host's site
-- list refer to), its display name, and the time zone that defines its day.
-- The backup schedule uses the time zone of the first site by position.
CREATE TABLE site (
  code     TEXT PRIMARY KEY,
  name     TEXT NOT NULL,
  zone     TEXT NOT NULL,
  position INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- The other settings an Administrator sets on the staff pages, such as the
-- organization's name, the public address, the retention period and the
-- appearance. A key with no row is a setting that has not been set yet.
CREATE TABLE setting (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT, WITHOUT ROWID;
