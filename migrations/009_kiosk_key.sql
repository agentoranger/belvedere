-- The key of a tablet's browser: the 32-byte public key of an Ed25519 key
-- pair. The browser stores the private key as non-extractable, so no script
-- can read it. When the tablet's cookie is lost, a signature made with the
-- private key obtains a new token. Null until the tablet's page has sent a
-- key, and null again once the tablet is revoked. A key belongs to one
-- browser, so it is unique to one row.
ALTER TABLE kiosk ADD COLUMN device_key BLOB;

CREATE UNIQUE INDEX kiosk_device_key ON kiosk (device_key) WHERE device_key IS NOT NULL;
