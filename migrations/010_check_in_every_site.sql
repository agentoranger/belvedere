-- A search by date that names no site, which is an Administrator's over the
-- whole installation, and its export. The index of a site's check-ins by
-- time begins with the site and does not serve it.
CREATE INDEX event_check_in_every_site ON event (at) WHERE type = 'check_in';
