-- Serves a search by date with no site (an Administrator's search across the
-- whole installation) and its export. The index of a site's check-ins by
-- time starts with the site column, so it cannot serve that query.
CREATE INDEX event_check_in_every_site ON event (at) WHERE type = 'check_in';
