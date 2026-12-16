-- People are told in Teams as well as by email.

-- When the person a Host picked was sent, in Teams, the notification that
-- a guest is scheduled for them, or when Teams refused it for them. Empty
-- until then. An entry made while nobody is told in Teams is written as
-- told.
ALTER TABLE expected_guest ADD COLUMN host_told_teams TEXT NOT NULL DEFAULT '';
