# Backups, restore and reset

The container is disposable and never backed up whole: one script rebuilds it, so only the database is kept. Backups are an Administrator's choice, all off on a fresh install. While no copy of the record leaves the container (no backup scheduled over SSH or SMB, no auditing to a syslog collector or the SharePoint visitor log), every Administrator page shows a plain notice, not an alert, that says so, and the setup checklist's step stays open.

The page has a schedule (off, or daily at a time in the first site's time zone), a destination (this container only, SSH or SMB), and four actions: Back up now, Download, Restore, Reset. A backup is due whenever the latest scheduled time has passed without a successful backup, so a new schedule backs up within a minute and a failed backup is retried an hour later.

## Backups (**must**)

- One job performs every backup: it writes a snapshot with `VACUUM INTO` to a file named for the weekday (`visitor-monday.db`, in `snapshots/` of the data directory), then copies it to the destination under the same name. Each location keeps seven files, each overwriting the one a week older. A snapshot that fails leaves no file.
- Back up now runs the same job, which also tests a new destination. Leaving the page does not stop it: a copy that is cut off leaves a broken file at the destination. Download sends a fresh snapshot to the browser.
- **SSH.** The service generates its own key pair once with `ssh-keygen` (again if that was cut off), and the page displays the public key to install on the target, so no secret is typed or displayed. The target's host key is recorded on the first successful connection (`StrictHostKeyChecking=accept-new`) and displayed as a fingerprint; if it changes, the copy fails until an Administrator ticks "forget the recorded host key".
- **SMB.** The password is entered once and never displayed. It is stored only while SMB is the destination: saving another destination deletes it, and a save of another server without it is refused. The copy uses `smbclient`, which needs no mount, and requires SMB 3 or newer with encryption.
- The copy runs the system's own `scp` or `smbclient` as the service's user, with a fixed path, a fixed argument list, an empty environment and a timeout, never through a shell; neither program reads a configuration file. The SMB password reaches `smbclient` in a credentials file, never on the command line.
- Every field an Administrator enters is validated against a strict allow-list before it is stored: letters, digits, dot, hyphen and underscore for host, user, share and domain, plus the forward slash for the folder. No field may start with a hyphen, so no input can become a command-line option or a command.
- The backup settings, the key pair, the recorded host key and the SMB credentials are files in `backup/` of the data directory (`web-server.md`).
- A failed backup raises `backup_failed`, which the next successful backup clears. A backup that the end of the service cuts off is repeated at the next start if it was due. Any other counts there as failed.

## Restore and reset (**must**)

A restore replaces the database with an uploaded snapshot. A reset replaces it with an empty one (no visits, no NDA text, no enrolled kiosks) and keeps the sites, the settings and the look. Both replace the whole record, so both are hard to trigger by accident and impossible to perform without a trace:

- **An upload is validated before anything changes.** It is streamed to a file in the data directory, opened read-only with `trusted_schema=OFF`, and must pass SQLite's `integrity_check`, the kiosk's `application_id`, a schema version no newer than the running binary's, tables, indexes and triggers exactly as the migrations create them for that version, and Verify. A file that fails is deleted, the page names the failed check, and the database is not modified.
- **The swap happens at startup.** An accepted upload, or a reset, is staged as a pending file and the service shuts down gracefully; the supervisor restarts it, and startup moves the new database into place, so no request handler ever replaces a database. The old database stays until the last step, a single rename, so the next startup completes a swap interrupted at any point. A staged file that cannot be moved into place is discarded with an error in the log, and the service keeps its database.
- **The record shows that it happened.** The new database's first event is a `restore` or `reset` event whose replaced head is the last `row_hash` of the replaced chain, and the log line names the Administrator and both heads; the Administrator who performed it cannot remove either. A database that cannot be read is still replaced: the event names no head, the tablets must enroll again, and the log says so.
- **Each asks for confirmation twice.** Each has its own form, whose button works only after the service's host name is typed: the browser restricts the field to that name without a script, and the server checks it again before it reads the file.
- **Everyone signs in again afterwards.** A restore brings back the snapshot's users. After a reset there is only the first account, with the password that the reset's form asks for.
- **A restore keeps this installation's tablets as they are.** A tablet enrolled or revoked here stays so, whatever the snapshot holds, and keeps its number unless the snapshot has another tablet under it; a tablet known only to the snapshot keeps the snapshot's state. On an installation with no row for such a tablet, the snapshot's enrollments return, including a tablet revoked after the snapshot was taken; revoke it again on the Kiosks page.

Limit of a restore: an uploaded database whose chain was rebuilt from the start passes Verify, the chain's limit (`record.md`). The `restore` event and the log line cannot be avoided, and a head recorded before the restore is not found in a rebuilt chain.

## Safety copies (**must**)

Before the database is migrated, restored over or reset, the service saves a copy of it in the data directory, named for the operation: `before-migration.db`, `before-restore.db`, `before-reset.db`. A newer copy replaces an older one of the same name, and the scheduler deletes each copy after seven days. A copy that could not be finished is deleted.

## Decisions

- **Snapshot files are not expired by age.** Owner decision (2026-12-16). Each is named for its weekday and replaced a week later, so no clean-up code is needed.
- **A snapshot is one `VACUUM INTO` on the single write connection.** Owner decision (2026-12-16). Check-ins wait while it runs (0.35 seconds for 104 MB), while a second connection with write access would weaken the single-writer rule; reconsider if a database reaches several gigabytes.
- **A failed snapshot leaves nothing behind.** SQLite leaves its partial output in place: guest details in a file that is not a backup.
- **The SMB password is stored only while SMB is the destination.** Otherwise a password no backup reads stays on disk, reported as saved, with nothing on the page to remove it. Clearing the SMTP username deletes that account's password the same way.
- **Auditing clears the backup notice, as a backup destination does.** Owner decision: a log at a collector or the visits in a SharePoint list are stored elsewhere. Accepted: forwarding the log alone also clears it, although the log restores no visit; narrowing the rule is one condition in `unkept`.
- **A restore keeps this installation's tablets.** An enrollment is a fact about the lobby today, and a restore must not bring a revoked tablet back. Over a database that cannot be read nothing says which tablets were revoked, so every enrollment in the snapshot ends.
- **A start that fails right after a restore leaves the followers where the restored database had them.** Owner decision (2026-12-18): accepted. At most the last minute before the snapshot is sent or written again, and closing the window would move the keys of two packages into the store's replacement.
- **A test of every column checks what a restore and a reset carry over.** The statements that copy tablets, sites and settings list their columns by hand, since one shared list would need a role per column per statement; the test fails a migration that adds a column until it is carried over.
- **The database a restore or a reset replaces is kept as the closed file itself, with its write-ahead log where it could not be read.** A copy made through SQLite needs every page readable, and a restore is the remedy for a database that cannot be read to its end, which may hold committed visits in the log alone. The copy before a migration is a snapshot, because the database is open then; a start stopped while applying what is staged leaves it staged.

Never to be done: storing the database in a Git repository. Its history would keep every purged visitor permanently, and the data would leave the organization's boundary.

### Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| Only the database is backed up, never the container. | A rebuild from a snapshot loses the visits recorded after it, and a broken system package has no automatic recovery: the lobby uses paper until a person intervenes. |
| Backups are off until an Administrator turns them on. | A new installation has no backup, and every page says so. |
| Restore and reset exist, although the record is append-only. | An Administrator can replace the record, even with a chain rebuilt from the start, but never undetected. A root-owned switch would protect better but needs the shell access the page avoids. |
| A reset takes the new password of `admin` from its form. Owner decision (2026-12-27). | Whoever has an Administrator's session can reset the installation and then sign in to it as `admin`. Rejected: a setup code after a reset, which needs root; keeping the account of whoever resets, since a reset removes every user. |

### Left out

- **A test of an uploaded database's rows against the schema's CHECK constraints.** SQLite reads no CHECK constraint from a file it opens read-only, so `integrity_check` passes over them, and an upload is not opened for writing before it is accepted. The schema has two, both on the US person answer: a value outside them reads as No in a visit and fails the list of expected guests that holds it, and whoever can change a snapshot can change more than that within the constraints.
