-- A host may enter a guest's email address ahead of the visit. A check-in
-- that uses the entry and sends none takes it from here: the tablet is
-- never told it. Null where the host entered none.
ALTER TABLE expected_guest ADD COLUMN email TEXT;
