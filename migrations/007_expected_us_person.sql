-- A host may answer the US person question for a guest ahead of the visit.
-- The guest is then not asked it on the tablet: the check-in that uses the
-- entry takes the answer from here. Null leaves the question to the guest.
ALTER TABLE expected_guest ADD COLUMN us_person INTEGER CHECK (us_person IN (0, 1));
