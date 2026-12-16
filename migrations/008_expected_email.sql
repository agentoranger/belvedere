-- A host may enter a guest's email address ahead of the visit. A check-in
-- that uses the entry and submits no address takes it from this column. The
-- address is never sent to the tablet. Null if the host entered none.
ALTER TABLE expected_guest ADD COLUMN email TEXT;
