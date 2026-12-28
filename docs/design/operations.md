# Operations

## Operating a kiosk

- **Provisioning.** `deploy/provision/` is one idempotent script (a second run changes nothing) that turns an empty Alpine container, which uses the host's clock, into a working kiosk. It installs the files of an optional root-only seed folder (a certificate and its key, the settings file, another repository's address, a deploy key), and creates a self-signed certificate if none was provided. Its first run records the repository it was cloned from as the one the kiosk follows; a later run changes that only from the seed folder, and says so when its clone came from another repository. Last, it runs the update script once, which builds the first release as it builds every later one, then the web server, and, like every later run, adds what root's crontab lacks: the root job, and the repair with the container's start. A web server that cannot be built then does not stop it: Alpine's serves until a later run has built one.
- **Rebuild.** Provision a container from the empty template, set the password of the first account with a setup code, restore the newest snapshot (users and kiosks included), and configure again the settings stored outside the database ("Configuration" in `interface.md`; `deploy/README.md` lists them). Visits recorded after the snapshot are lost, unless the old container's disk is still readable: then its `/var/lib/visitor/` replaces the new one's (`deploy/README.md` has the steps).
- **Logging.** The service log is `/var/log/visitor/visitor.log`, rotated daily after 02:00 to a file named for that day, compressed a day later, and deleted by the root job once past the log retention period. Its lines hold time, level, request id, route, status, duration, kiosk id or user id, visit id, and `refresh` for a page that refreshed itself. A handler that panics answers with status 500 and logs an error with the stack. The web server logs no request, not even a failed one; `/var/log/caddy/caddy.log` holds only what Caddy reports about itself.
- **Retention.** The scheduler purges `visitor_detail` rows older than the configured period within a minute of a row passing it or of the period being shortened, at most 500 visits a minute. A purged visit's details still exist: in each weekday's snapshot until the next successful snapshot on that weekday replaces it, which is seven more days while scheduled backups run and succeed, and without limit once they are turned off or while they fail; in a safety copy for up to seven days; in any file an Administrator downloaded; as name and company in the mailbox of everyone notified of the visit; in full in the SharePoint visitor log while the tenant keeps the item; and at the backup destination while it keeps its own history. The documented retention period has to account for the longest of these.
- **Export.** The CSV export for a date range (all sites for an Administrator, the Host's own sites for a Host) is the visitor and physical access evidence an assessment requires. It is formatted from one read of the record and sent with its length, so that a download cut short cannot pass for a complete file. Its log line records the rows selected (`exported`), the rows the connection accepted in full (`written`) and, when it stopped early, why (`stopped`).
- **Tablet replacement.** Revoke the old kiosk and enroll the new one; no part of the record is stored on the tablet.
- **Certificate.** The organization's own certificate authority issues it, and the TLS Certificate page imports it in whatever files the authority or Windows produced, or generates the key and the CSR so that the key never leaves the kiosk. Its key is ECDSA (NIST P-256), ECDSA (NIST P-384) or RSA (2048-bit or larger); any other is rejected. Renewal is the same import. A kiosk with a public hostname can use Let's Encrypt instead (`web-server.md`, `deploy/README.md`).

## Alerts

An alert appears as a code in `/healthz` and as a sentence in a banner on every Administrator page. The page that shows what an alert is about brings it up to date itself, so that no page says that all is in order below a banner of the last minute. The service log gets a line for each change, `an alert was raised` as an error and `an alert was cleared` as information, with the code in the field `alert`; where the service knows the cause, a line of its own names it. After a start, each alert that still stands is raised and logged again, and one that ended with the restart gets no line. Each change to the list is emailed to the alerts address while email is on (`notifications.md`). A container that is down sends neither a line nor an email, so a monitor can watch `/healthz` without a code change. The alerts of the four destinations (`mail_failed`, `teams_failed`, `syslog_failed`, `sharepoint_failed`) are stored while raised, and `mail_refused` follows from the stored list of addresses, so a restart clears none of them.

The service raises `disk_low` while less than 500 MB is free on the disk that holds the database. It measures the disk every minute, except during an update run, whose builds take up to 2 GB for some minutes. A service that starts during a run therefore raises the alert only after it, and until then the alert counts as cleared. On a full disk every check-in and every sign-in is refused, while `/healthz`, which writes nothing, still answers with 200.

## Before production

The code waits for none of these. Each is for the organization to settle.

| Item | Why it matters |
| --- | --- |
| GitHub rules | `main` rejects force pushes and deletion, and `v*` tags cannot be moved or deleted. Multi-factor authentication on the account. |
| NDA wording and acceptance | Whether a tap on I agree next to the guest's displayed name, recorded with time, version and hash, meets counsel's standard, and whether the guest should receive a copy. |
| The US person question | What a host does when a guest answers no. The wording on the tablet is part of the product and no setting changes it (owner decision, 2026-12-17); what follows from the answer is the organization's own procedure. |
| Retention periods | A new installation starts with two years for guests' details and 90 days for its logs. The organization's own period for the details must account for every place a purged visit's details remain (Retention, above), the SharePoint visitor log and the mailboxes of the people notified included. |
| Tablet management | A dedicated kiosk device, or a standalone kiosk browser, that keeps cookies across a restart. |
| Tablet's browser | Autofill and saved form entries turned off by the device's management. Chrome ignores `autocomplete="off"` for a name, email or address, so one guest could be offered what another typed. |
| Tablet network | The tablet reaches the kiosk on TCP 443 and its own update services, and nothing else internal. |
| Certificate | Its lifetime and template at the organization's certificate authority. |
| `latest-stable` | Whether unattended upgrades to a new Alpine release meet the organization's change control. |
| The newest web server and modules | Whether unattended builds with releases of Caddy and of modules that no lab run has seen, SQLite's among them, meet the organization's change control. The firewall rule from the container to Go's module proxy and checksum database, or to a proxy of the organization's own: without one a kiosk installs no later release, and raises `update_failed` each night. |
| Backup destination | A location inside the organization's boundary, an account that can write to only one folder there, and the firewall rule to it. |
| Sign-in sources | For Entra ID, the app registration as `docs/MICROSOFT365.md` sets it up. For Active Directory, a read-only account, the two groups, a group per site, the authority certificate and the firewall rule. The first sign-in against the real source is its test. |
| Notifications and auditing | The firewall rules from the container to the SMTP server and to the syslog collector, each one host on its configured port. The test email and the test message to the collector are their tests. |

## Decisions

### Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| An alert is sent only by the service that raised it: by email, and with its log to a syslog server. | If the container is down, or neither is set up and works, nobody is notified until a guest cannot check in or an Administrator signs in. A monitor can watch `/healthz`. |

### Left out

- **Setting the container's clock (its time zone) from the staff pages.** Provisioning sets it from the first site in the settings file.

### What the lab cannot show

- **Disk space that only root may use.** The lab's storage keeps none, so the test of `freeSpace` would pass there if the service counted that space as free.
