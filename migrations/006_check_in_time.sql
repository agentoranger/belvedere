-- The check-out list, the search by date and the midnight close each query
-- one site's check-ins in a time range. Without this index they scan every
-- check-in the installation ever recorded, and the record only grows.
CREATE INDEX event_check_in_at ON event (site, at) WHERE type = 'check_in';
