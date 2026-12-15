-- The people of a site: who its tablet suggests as the person a guest is
-- visiting, and who a Host picks as that person for an expected guest. A
-- row is one person as the last read of the site's directory groups found
-- them. person is what makes two rows two people: the user principal name
-- in lower case, which one person has in both directories, and for someone
-- without one the directory and its own name for them. A tablet is given
-- the names of a site's rows and nothing else of them. Each read replaces
-- the site's rows. directory_person is written no longer.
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

-- Until its first read, a site suggests the names it had.
INSERT INTO site_person (site, person, name)
  SELECT site, 'name:' || name, name FROM directory_person;

-- The address of someone who may sign in: the directory's for a person of
-- one, and what an Administrator entered for a local account.
ALTER TABLE user ADD COLUMN mail TEXT NOT NULL DEFAULT '';

-- The one of the site's people a Host picked as the person an expected
-- guest visits, as they were when the guest was entered. All three are
-- empty where the host's name is nobody's of the site's people: host is
-- then text, as it is in the record.
ALTER TABLE expected_guest ADD COLUMN host_mail TEXT NOT NULL DEFAULT '';
ALTER TABLE expected_guest ADD COLUMN host_upn TEXT NOT NULL DEFAULT '';
ALTER TABLE expected_guest ADD COLUMN host_entra TEXT NOT NULL DEFAULT '';
