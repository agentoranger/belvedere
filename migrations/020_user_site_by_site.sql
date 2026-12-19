-- A site's Hosts are among its people: a tablet suggests their names, and
-- the Expected Guests page offers them. The primary key finds the sites of
-- a user, not the users of a site, so without this index each of those
-- reads looks at every user, or at every site of every user.
CREATE INDEX user_site_site ON user_site (site);
