-- The people of a site: the names its tablet suggests for the person a guest
-- is visiting, and the people a Host can pick for an expected guest. A row
-- is one person as found by the last sync of the site's directory groups.
-- person is the key that tells two people apart: the user principal name in
-- lower case, which is the same in both directories, or, for a person
-- without one, the directory plus that directory's identifier for them. A
-- tablet receives only the name column of a site's rows. Each sync replaces
-- the site's rows. directory_person is no longer written.
CREATE TABLE site_person (
  site   TEXT NOT NULL,
  person TEXT NOT NULL,
  name   TEXT NOT NULL,
  -- The address a message for the person goes to, their user principal
  -- name, and their object ID in Entra ID: each empty where the read gave
  -- none.
  mail   TEXT NOT NULL DEFAULT '',
  upn    TEXT NOT NULL DEFAULT '',
  entra  TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (site, person)
) STRICT, WITHOUT ROWID;

-- Until its first sync, a site keeps suggesting the names it already had.
INSERT INTO site_person (site, person, name)
  SELECT site, 'name:' || name, name FROM directory_person;

-- The email address of a user: the directory's value for a directory
-- person, or the address an Administrator entered for a local account.
ALTER TABLE user ADD COLUMN mail TEXT NOT NULL DEFAULT '';

-- The person of the site whom a Host picked as the person an expected
-- guest visits, as that person's row was when the guest was entered. All
-- three are empty if the host name matches none of the site's people; host
-- is then free text, as it is in the record.
ALTER TABLE expected_guest ADD COLUMN host_mail TEXT NOT NULL DEFAULT '';
ALTER TABLE expected_guest ADD COLUMN host_upn TEXT NOT NULL DEFAULT '';
ALTER TABLE expected_guest ADD COLUMN host_entra TEXT NOT NULL DEFAULT '';
