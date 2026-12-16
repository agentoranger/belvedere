-- The names a site's tablet suggests for the person a guest is visiting, as
-- found by the last sync of that site's directory group: display names only.
-- Each sync replaces the site's rows.
CREATE TABLE directory_person (
  site TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (site, name)
) STRICT, WITHOUT ROWID;
