-- The key of a tablet's browser: the public half of an Ed25519 pair, 32
-- bytes. The browser keeps the private half where no script can read it
-- out, and a signature made with it gets the tablet a new token when its
-- cookie is gone. Null until the tablet's page has sent one, and again once
-- the tablet is revoked. A key is one browser's, so one row's.
ALTER TABLE kiosk ADD COLUMN device_key BLOB;

CREATE UNIQUE INDEX kiosk_device_key ON kiosk (device_key) WHERE device_key IS NOT NULL;
