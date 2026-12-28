# The record

## Requirements

The record is an append-only event log; nothing is updated in place. `migrations/` defines the schema.

`event` is the log, `visitor_detail` holds one visit's personal data with its salt, and `nda_version` every NDA text ever published. `site_person` holds each site's people as the latest directory sync found them. `setting` also holds internal state (notification and SharePoint positions, the alert list last notified, rejected recipients, the messages that wait for a mailbox). `directory_person` is unused and kept because migrations only add.

Event types: `check_in`, `check_out`, `check_out_undone`, `staff_check_out`, `auto_close`, `purge`, `restore`, `reset`, `publish`.

There is no `visit` table; a visit consists of its events. Its state comes from its newest state-changing event (the types listed before `purge`), and it is open when that event is `check_in` or `check_out_undone`. A unique index on the visit id of `check_in` events makes check-in idempotent.

Integrity rules (**must**):

- `row_hash` is SHA-256 over `prev_hash` plus the canonical serialization of the row.
- The detail digest is SHA-256 over the canonical `visitor_detail` row, so the chain commits to what the guest entered and agreed to. The row contains a salt of 16 random bytes, generated at check-in and deleted with the row, so after a purge the digest cannot confirm a guess about who visited.
- Publishing an NDA text stores the `nda_version` row and appends a `publish` event holding the text's SHA-256, in one transaction. No text is copied into the chain or a visit's rows: a check-in references its version by id. If the record has no `publish` event, the service appends one for each version at the next start.
- Triggers reject `UPDATE` and `DELETE` on `event` and `nda_version`, and `UPDATE` on `visitor_detail`. A detail row is written once and deleted once.
- The retention purge deletes the `visitor_detail` row and appends a `purge` event in one transaction, then checkpoints the write-ahead log; behind a reader the checkpoint gives up after a quarter of a second and is owed to the next minute. The chain shows that a record existed and was purged, and with `secure_delete` neither file holds any byte of the deleted row.
- Timestamps are server-side UTC, displayed on the staff pages in the reader's time zone, which the browser reports, and in messages in the site's. Client clocks are never trusted.
- **Verify** checks every link of the chain, the digest of every remaining detail row, that every visit without a detail row has a `purge` event, and every NDA version's text against its `publish` event. A visit's first `check_in` and a version's first `publish` are authoritative; a second one is a problem. Verify also reports a row not stored in the form the service writes. It runs after each start, beside the requests the service already answers, and on request. A failure raises `chain_broken` and never stops the service: the lobby keeps working and new events are still appended.

What the chain proves: a change to any row is detected unless every later hash is recomputed, which an attacker with write access to the database file can do. So the chain head (the last sequence number and its `row_hash`) is recorded where the service cannot later rewrite it: the scheduler logs it at every start and once a day, the Verify page displays it, and every printed visit record includes its own row hashes. Verify accepts a recorded head as optional input and reports whether the chain contains it. A head the chain lacks is kept in the settings and checked by every later Verify, the one at startup included, until a head the chain contains is entered; a reset drops it. With log forwarding (`auditing.md`), that line is also recorded outside the container.

**Canonical serialization.** Hashes are computed over one exact byte format, so any future implementation can verify old records: the ASCII prefix `v1`, then each field in the column order documented in `internal/visit`, each written as its UTF-8 byte length in decimal, a colon, and the bytes. Integers are decimal text, times are RFC 3339 UTC to the second, booleans are `0` or `1`, raw bytes are lowercase hex, and a null has length `-1` and no bytes. Golden test vectors for the format are committed and never change.

**The visit record.** The staff view renders a print-styled page per visit: the exact NDA text of its version, the visitor's details, the acceptance statement, the time, site and kiosk, and the record's hashes. Printing it to PDF from the browser produces the file copy. There is no PDF library.

## Decisions

- **The store lists the state-changing event types explicitly, in one place.** A rule such as "every type except purge" would let a new event type change a visit's state before anyone decided it should.
- **Verify takes a visit's first `check_in` and a version's first `publish` as authoritative.** Someone with write access to the file could otherwise link a second one into the chain, committing the record to other details or another text while every earlier hash stays valid.
- **Verify reports a row not stored in the form the service writes.** Hashes cover decoded values but queries compare stored text, so a time rewritten in another notation would move a visit to another day in the check-out list, the close, the purge and a date search without breaking a hash.
- **A published NDA text is bound to the chain by an event of its own.** Outside the chain the agreed text could be replaced and Verify would still pass; the event holds only the digest, so the canonical format is unchanged.
- **A site's day starts at the first moment that exists on that day in its time zone.** Where a clock skips midnight, the hour before belongs to the previous evening, so a visit from it is closed that night, not a day late.
- **Removing a site closes its open visits as the system, in the same transaction.** The midnight close iterates only existing sites, so such a visit would stay open forever, and requiring every guest to be checked out first would tie an Administrator to the lobby.
- **The write-ahead log is checkpointed only when owed: after a purge, after a checkpoint a reader blocked, and once after start.** Owner decision (2026-12-16). `secure_delete` leaves the purged row's old page in the log until a checkpoint, and a checkpoint waits for readers with every check-in behind it (5.5 seconds behind Verify). The purge's own checkpoint therefore gives up after a quarter of a second and stays owed to the next minute; only the Database page's tasks wait the whole busy timeout.
- **The scheduler's per-minute queries of the record run on the read pool, open a write transaction only once they find work, and do not grow with the record.** A check-in would otherwise wait behind a query that finds nothing. The purge remembers the check-in time of the oldest visit with details, and a check-in earlier than that lowers it, so the purge may read once too often but never once too few.
- **One purge run takes at most 500 visits.** A run is one transaction on the single writer, which blocks check-ins, and a year of visits can fall due at once.
- **The statements every request runs, and those a transaction runs for every person or visit, are compiled once and kept.** SQLite takes longer to compile such a statement than to run it: on two cores a tablet's lookup fell from 27 to 13 microseconds, a staff request's session from 107 to 28, a check-in from 187 to 119, a purge run of 500 visits from 18 to 11 milliseconds and an unchanged sync of 2,000 people from 0.19 to 0.11 seconds. Only a text that is a constant is kept, since one built for its request would stay for as long as the service runs; a text first met inside a write transaction is compiled for that transaction and kept once the one write connection is free, because a request that waited for the connection a second time took up to half as long again beside a snapshot (66 milliseconds against 46).
- **A search by text reads no check-in older than the purge's oldest visit with details.** Only a visit with details can match, and without the bound a rare name reads the whole record; the bound holds only while that time is never later than the true oldest.
- **Searches by date have one index with the site and one without.** Without the second, an Administrator's search over every site reads every check-in ever recorded.
- **A page of the newest visits is read in index order, one `UNION ALL` part per site, with no sort.** Reading from the end of the record reads all of it on each Dashboard refresh for a site or Host with fewer visits than a page (67 to 83 ms at 100,000 visits).
- **A transaction that appends several events reads the chain head once.** The write lock is held from the transaction's start, so nothing appends in between; a test pins a fixed workload's record byte for byte.
- **The service keeps no sampled index keys.** A full `ANALYZE` keeps sign-in names, addresses and kiosk token hashes in `sqlite_stat4` after the account is gone; the Optimize task's limited `ANALYZE` keeps only row counts and yields the same plans.
- **The read pool keeps `database/sql`'s defaults: no limit on open connections, two kept idle.** Any limit from 1 to 8 moved the wait from the write connection to the pool: staff pages took twice as long under stress, and a tablet waited up to 80 ms behind Verify.
- **The page cache stays at 2 MB per connection, and `mmap_size` and `temp_store` at SQLite's defaults.** A 64 MB cache gained nothing, because the operating system's cache already holds the file.
- **The export is built in memory before it is sent, with no limit.** A read paced by a slow client would hold up the purge's checkpoint and the check-ins behind it, and at 100,000 visits building used less peak heap than streaming.
- **The health route's write probe stays live, on the one writer.** Beside tablets, a sync and a snapshot it cost guests nothing measurable, and its slowest wait (0.9 seconds) is within the update run's 5 seconds per try.
- **The host is free text, and a staff check-out is an event of its own with no kiosk.** No visit depends on a directory entry or an expected guest that may be gone tomorrow, and who closed a visit is in the log, which the service cannot alter.
- **A check-out that cannot be performed never says why.** Another site's, another day's, a closed and an unknown visit get the same response, so the tablet learns nothing.
- **An expected guest's id is a random string.** Row numbers are reused, so a tablet still showing yesterday's list could use up someone else's entry.
- **A tablet names the agreement by the digest of its text, not by its version number.** After a restore, the next text published takes the number of one that the restore took away, so a tablet that was offline meanwhile would record consent to a text its guest never saw.
- **A check-in removes the entry it names, even when the form's name differs.** Owner decision (2026-12-17). The service cannot tell a guest who tapped the wrong line from one who corrected their own name, whose entry would otherwise stay offered all day.
- **The person visited is chosen on the Expected Guests form from a search of at most 20, and can still be typed.** Owner decision (2026-12-19): a list of every person of a Host's sites reached 100,000 people and over half a second, and search as the user types needs script the budget has no room for. Typed text is kept because a site without a directory group has no list; a name two people share is rejected because a guess would notify the wrong person.
- **An expected guest's entry stores a copy of the person as they were.** A sync replaces a site's people, and someone who left the group since is on no list on the day the guest arrives.
- **A recorded chain head that is well formed but not in the chain raises the alert, which lasts until a head the chain contains is entered.** That is what a rewritten record looks like, and the service cannot tell it from a mistyped hash because it has no second copy of the recorded head; a value without the shape of a head is rejected as a typing error. The head is kept because alerts live in memory: a restart verifies without it, and a rewritten chain with recomputed hashes passes, which cleared the alert and sent "alert cleared".
- **The service answers before it has verified the record.** Owner decision (2026-12-25). The verification reads every visit, so a start that waited for it would take longer each year; a record that fails raises its alert seconds after the start instead of with it.

### Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| Root has full control. | Root can rewrite the log and the database. Only anchors outside the container survive: a chain head written down, a printed visit record, a snapshot at the backup destination, the log at a syslog collector, and the SharePoint visitor log. |
| The record stores the answer to the US person question, but not who gave it. | A visit where the host answered in advance looks the same as one where the guest answered. |

### Left out

- **An index in place of the value the purge keeps in memory.** The details and their check-in time are in different tables, so no index finds the oldest visit with details; a check-in time column on the details needs a backfill and a second code path for rows an older release writes after a rollback, and checking only the newest check-in older than the period fails once the clock is set back by more than the period.
