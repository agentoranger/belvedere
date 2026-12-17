-- The role that a directory gave at the sign-in that created the session.
-- A person in both directories can have a different role in each, and a
-- session has the role of its own sign-in: a later sign-in through the
-- other directory does not change what this session may do. Empty for the
-- session of a local account, whose role is the account's own and changes
-- as soon as an Administrator changes it, and for a session created before
-- this column, which uses its user's role.
ALTER TABLE admin_session ADD COLUMN role TEXT NOT NULL DEFAULT '';
