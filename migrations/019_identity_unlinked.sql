-- An Administrator can unlink the Entra ID account of a person whose two
-- accounts were linked by a name. The mark on that account keeps it from
-- being linked by a name again: a link that an Administrator removed is
-- not made again by the next directory sync. A security identifier, which
-- is exact, still links the account, and Relink removes the mark.
--
-- The Unlink and Relink actions no longer exist, and nothing reads or
-- writes this column. It stays, because migrations only add.
ALTER TABLE user_identity ADD COLUMN unlinked INTEGER NOT NULL DEFAULT 0;
