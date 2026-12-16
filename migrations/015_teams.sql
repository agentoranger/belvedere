-- Notifications are sent in Teams as well as by email.

-- When the person a Host picked was sent the Teams notification that a
-- guest is scheduled for them, or when Teams rejected it for them. Empty
-- until then. An entry created while Teams notifications are off is stored
-- as already notified.
ALTER TABLE expected_guest ADD COLUMN host_told_teams TEXT NOT NULL DEFAULT '';
