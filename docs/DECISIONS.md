# Decisions

This page records why the kiosk is built as [DESIGN.md](DESIGN.md) describes: the option chosen over the alternative, what each choice costs, what was left out, what the lab cannot show, and what an organization decides before production.

Any change to a **must** of the design, to its routes, settings or limits, or to the dependency budget gets an entry here, in its section. The page holds current decisions only: a change to a decided subject rewrites its entry, and an entry that no longer applies is removed.

An entry is the decision in bold, in one sentence, then its reason in one or two sentences: the alternative rejected and what it would have cost. An entry does not restate the design or the code and tells no history. A decision that is the only reasonable choice gets no entry. "Owner decision" marks a decision that only the owner changes.

## Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| Releases are not signed. | The repository is the only root of trust: whoever can push to it ships code to every kiosk. The GitHub account's sign-in security and the rules on `main` and the tags guard production. |
| A kiosk fetches its repository over HTTPS with no credential. | The source, and the fact that the organization runs it, are public; in return setup is a clone and one script. A private copy needs a deploy key. |
| The container builds each release itself, with no CI. | A production host has a compiler and git. The build runs as its own user, offline, with cgo off, so it runs no code from the modules it compiles. |
| An alert is sent by email only, by the service that raised it. | If the container is down or its email fails, nobody is notified until a guest cannot check in or an Administrator signs in. A monitor can watch `/healthz`. |
| Only the database is backed up, never the container. | A rebuild from a snapshot loses the visits recorded after it, and a broken system package has no automatic recovery: the lobby uses paper until a person intervenes. |
| The container follows Alpine `latest-stable`. | A new Alpine release is installed untested with the kiosk. |
| Backups are off until an Administrator turns them on. | A new installation has no backup, and every page says so. |
| Restore and reset exist, although the record is append-only. | An Administrator can replace the record, even with a chain rebuilt from the start, but never undetected. A root-owned switch would protect better but needs the shell access the page avoids. |
| The check-out list and the expected guests are shown on the tablet. | Anyone in the lobby sees first names and last initials, can check out any visit open today, and can read an expected guest's name, company, host and purpose. A wrong check-out not undone in time stays in the record. |
| The tablet suggests names from a directory group, in a list embedded in the page. | Up to 1,000 staff display names reach the lobby; in return no route, script or request filters them. A list of the site's Hosts alone would expose less. |
| The first account is `admin` with the password `password`. | Until the first sign-in everyone knows the password; until it is changed the account reaches one page and `default_password` is raised. Rejected: a one-time setup code printed during provisioning. |
| A second factor is offered, and required only where an Administrator turns on the switch. | An account without one is protected by its password alone, limited to five attempts in ten minutes. |
| The sign-in rate limit counts user names as well as source addresses. | Anyone who reaches the sign-in page can keep a user name locked out; the count is in memory, another sign-in source still works, and root can restore access. |
| Each rate limit counts at most 1,024 keys at one time. | A flood from over 1,024 source addresses within ten minutes keeps every other address from entering an enrollment code or a password until ten minutes after it; enrolled tablets and sessions keep working. Unbounded, it takes memory until the service stops. The per-name sign-in limit holds 40,960 names, because with 1,024, 52 addresses trying 20 names each would lock out every name not yet counted. |
| Plain LDAP can be selected. | Names and passwords then cross the network unencrypted. LDAPS is the default, the page warns while plain LDAP is selected, and LDAPS never skips the certificate check. |
| A Host's sites are assigned in the app, one person at a time. | A Host is managed in two places: the sign-in source gives the role, the app gives the sites. |
| A download requested through a link from another site is refused. | A link to the export in a wiki or a ticket returns 403. The session cookie is sent with links from any site so that links to pages work, and without the check any site could write a snapshot of the database to an Administrator's Downloads folder. |
| User accounts are stored in the database. | Every backup destination receives password hashes and second-factor keys; in return a restore brings back the users. |
| The certificate's private key is readable by Caddy's group. | Any process in that group can read the key; in return Caddy does not run as root. |
| `doas` and `unix_chkpwd` stay in the container. | They come with the container template and with a dependency of the SMB client, so the next upgrade would undo their removal or break because of it. No account can use them. |
| Root has full control. | Root can rewrite the log and the database. Only anchors outside the container survive: a chain head written down, a printed visit record, a snapshot at the backup destination, the log at a syslog collector, and the SharePoint visitor log. |
| The weekly rotation copies the service log, then truncates it. | A line written in the milliseconds between the two is in neither file, though a syslog collector receives it. The root process that appends the lines keeps the file open, so it cannot be renamed instead. |
| Checking a guest out on their behalf, dismissing the setup checklist and removing an expected guest have no confirmation prompt. | One press does each, and none can be undone. Confirmation is kept for actions with wider effect: revoking a kiosk, removing a site or a file, publishing a text, resetting a second factor, discarding a pending certificate or CSR, and restarting the service; a restore and a reset require the host name to be typed. |
| A name, or an agreement's text, that contains a non-printing character is rejected; an agreement exempts only the line feed and the tab. | Text normally written with a zero-width joiner, a soft hyphen or a direction mark does without it; in return no invisible character reaches the record, a printed visit, the export or a published agreement, whose text is hashed. |
| The record stores the answer to the US person question, but not who gave it. | A visit where the host answered in advance looks the same as one where the guest answered. |

Never to be done: storing the database in a Git repository. Its history would keep every purged visitor permanently, and the data would leave the organization's boundary.

## Why it is built this way

### The record

- **The store lists the state-changing event types explicitly, in one place.** A rule such as "every type except purge" would let a new event type change a visit's state before anyone decided it should.
- **Verify takes a visit's first `check_in` and a version's first `publish` as authoritative.** Someone with write access to the file could otherwise link a second one into the chain, committing the record to other details or another text while every earlier hash stays valid.
- **Verify reports a row not stored in the form the service writes.** Hashes cover decoded values but queries compare stored text, so a time rewritten in another notation would move a visit to another day in the check-out list, the close, the purge and a date search without breaking a hash.
- **A published NDA text is bound to the chain by an event of its own.** Outside the chain the agreed text could be replaced and Verify would still pass; the event holds only the digest, so the canonical format is unchanged.
- **A site's day starts at the first moment that exists on that day in its time zone.** Where a clock skips midnight, the hour before belongs to the previous evening, so a visit from it is closed that night, not a day late.
- **Removing a site closes its open visits as the system, in the same transaction.** The midnight close iterates only existing sites, so such a visit would stay open forever, and requiring every guest to be checked out first would tie an Administrator to the lobby.
- **The write-ahead log is checkpointed only when owed: after a purge, after a checkpoint a reader blocked, and once after start.** Owner decision (2026-12-16). `secure_delete` leaves the purged row's old page in the log until a checkpoint, and a checkpoint waits for readers with every check-in behind it (5.5 seconds behind Verify).
- **The scheduler's per-minute queries run on the read pool, open a write transaction only once they find work, and do not grow with the record.** A check-in would otherwise wait behind a query that finds nothing. The purge remembers the check-in time of the oldest visit with details, and a check-in earlier than that lowers it, so the purge may read once too often but never once too few.
- **One purge run takes at most 500 visits.** A run is one transaction on the single writer, which blocks check-ins, and a year of visits can fall due at once.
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
- **A check-in removes the entry it names, even when the form's name differs.** Owner decision (2026-12-17). The service cannot tell a guest who tapped the wrong line from one who corrected their own name, whose entry would otherwise stay offered all day.
- **The person visited is chosen on the Expected Guests form from a search of at most 20, and can still be typed.** Owner decision (2026-12-19): a list of every person of a Host's sites reached 100,000 people and over half a second, and search as the user types needs script the budget has no room for. Typed text is kept because a site without a directory group has no list; a name two people share is rejected because a guess would notify the wrong person.
- **An expected guest's entry stores a copy of the person as they were.** A sync replaces a site's people, and someone who left the group since is on no list on the day the guest arrives.
- **A recorded chain head that is well formed but not in the chain raises the alert, which lasts until a head the chain contains is entered.** That is what a rewritten record looks like, and the service cannot tell it from a mistyped hash because it has no second copy of the recorded head; a value without the shape of a head is rejected as a typing error. The head is kept because alerts live in memory: a restart verifies without it, and a rewritten chain with recomputed hashes passes, which cleared the alert and sent "alert cleared".

### The tablet

- **The oldest supported tablet is the oldest one that Chrome still updates (Android 10).** A browser that receives no fixes has no place in a lobby; Chrome before 137 cannot sign with the tablet's key and uses the cookie alone.
- **A tablet's enrollment is stored twice, as a cookie and as a key, and either alone is enough.** Owner decision: enrollment survives everything except clearing all browser data. A cookie can be lost without anyone clearing it; a second copy of the token in `localStorage` would be readable by any script that ever ran in the page, while a non-exportable key is usable only while such a script runs, and the one-minute challenge keeps it from collecting signatures.
- **The key is Ed25519, stored in IndexedDB.** Every supported browser can sign with it and the standard library verifies it in one call; IndexedDB is the only storage that keeps a key object without making it exportable.
- **Responses to a challenge are not rate-limited.** The enrollment limit protects a 40-bit code; a response without an enrolled key's private half fails on its HMAC or signature before the database is queried.
- **A cookie issued through the key carries a new token.** The server stores only the token's hash and cannot issue the old one, and ending the token a lost cookie held is safer.
- **A tablet whose site is not configured keeps its key, and is answered with 409.** A restore can bring back a site's tablets without the site, and after a 404 the browser would replace its key for a state that adding the site ends.
- **The log records whether an unrecognized tablet sent a cookie.** The enrollment page looks the same either way, and one word tells a cookie the server ended from one the browser lost.
- **The tablet's cookie is `SameSite=Lax`, like the staff cookies.** Strict withholds the cookie on arrival from a link, another app or a redirect, leaving the tablet on the enrollment page; the cross-site check covers every state-changing route.
- **The key script loads only on the enrollment page.** On the kiosk page it would be a fifth request; a browser that keeps its cookie but loses its key gets no new key until it is enrolled again.
- **The enrollment page carries the application's branding, and the guest's pages carry the organization's.** Owner decision: the lobby's branding belongs to the Administrator, and an application logo would be one more request on the guest's page.
- **The tablet uses, but never displays, what a Host enters in advance.** A person's status or email address does not belong in a lobby. Requiring the name to match keeps a guest who tapped another's line and typed over it from receiving that person's answer and address.
- **A page's one-hour age limit is counted from when it loaded,** not from the last touch: a lobby never idle for an hour would otherwise keep showing yesterday's names.

### Staff, roles and sign-in

- **There is no SAML.** Against Entra ID it does what OIDC already does, and it would add an XML signature library.
- **A sign-in is one form, with the code field beside the password.** A second page would need a half-signed-in state.
- **Recovering access takes a file and a restart, performed by root.** The running service is the only program that opens the database; a subcommand would open it as the wrong user.
- **Active Directory has a primary and a secondary server, not a list.** Owner decision. One server makes every directory sign-in depend on one domain controller, and a list would add a table to the page for a case nobody asked for.
- **Sync directories runs the directory sync from a button on both Users and Authentication.** Owner decision. Those are the pages where a missing person or group is looked for; otherwise a person added to a group appears only after the daily sync.
- **A directory sync requested while another runs is refused, not joined.** A joined sync would give a save of the Authentication page the result of a sync that read the settings before the save.
- **A directory sync is one transaction on the write connection, each lookup reads one index, and a site's people are rewritten only where they changed.** No check-in commits until the sync ends, and without the indexes its time grows with the square of the people (0.3 to 0.8 seconds at 2,000 against 1.5 to 1.9). The indexes are partial, so each lookup repeats their not-empty condition.
- **The directory sync lists both sign-in groups and states the role of everyone it lists.** An Administrator who never signed in would otherwise appear on no page, and a count of zero shows a wrong search base. Owner decision (2026-12-18): the Users page, and with it who counts as a site's Host, follows the directory within a day, or at once after Sync directories.
- **A directory account shows the name it signs in with, as a label that decides nothing.** Two people with one display name, or two accounts of one person, would otherwise be rows nobody can tell apart.
- **A person in both directories is one account, linked by values the directories keep the same.** Owner decision: the two directories converge on one identity per person. The SID is exact and arrives in the Entra ID token at no cost in permissions; the user principal name is what a sync of either directory sees first.
- **An email address links two accounts where nothing better does, and only where it is one account's on each side.** Owner decision: the fallback applies to every user. It covers the separate administrative account Microsoft recommends per directory, which no SID connects, and joins only the sites: each directory still decides who signs in and with which role. An identity keeps the address its own directory gave, so the match knows which directory said what. Rejected: the part of the Entra ID name before the `@`, a guess with several domains.
- **Only a SID undoes a link that a name made, and only the first SID of each identifier counts.** A sync learns no SID from Entra ID, so a name can link two accounts first, and a changed SID reaches the two directories at different times. Owner decision (2026-12-18): no page separates two linked accounts, because directory administrators alone maintain the names; a wrong link no SID contradicts stays until the database is corrected by hand.
- **When a SID separates two accounts, the Active Directory account keeps the row, the sites and the second factor.** The second factor is asked for after a password and so protects the Active Directory account, and after a wrong link nobody knows whose the sites were.
- **The exact link comes from the token, not from a Microsoft Graph query.** Learning every SID in advance needs a permission that reads every property of every user; until their first Entra ID sign-in, a person whose two directories share no name is two rows.
- **A merge keeps the row that has signed in, and either row's disabled flag.** That row is the one an Administrator assigned sites to and a session refers to, and an Administrator who disabled a person meant that person.
- **A session keeps the source and the role of its own sign-in.** Read from the account, an open session's role would change when the person signs in through another directory or two accounts are joined by mistake, and the higher of two roles would keep a person removed from one Administrators group an Administrator until the next sync.
- **A row's source and subject follow an identity the row still has.** An older binary after a rollback finds a person by them, and a removed identity, listed again, would return to the row unmatched.
- **An Entra ID person is identified by object ID.** The token's subject is valid only within one app registration and is in no membership list, so a sync could never find the account a sign-in created; a user principal name, which can be reassigned, never links the two.
- **Entra ID uses two groups, not two app roles.** Owner decision. App roles are set up in two places and show nobody until they sign in, while groups are read as Active Directory's are. The cost is two application permissions and one Graph call per sign-in, by group ID, so nesting counts and no group-claim size limit applies; `Directory.Read.All`, `Group.Read.All` or `User.Read.All` would read far more.
- **The service does not read whether an Entra ID account is disabled.** That needs `User.Read.All`; a disabled account cannot sign in at Microsoft and leaves the Users page when removed from its group.
- **A group that does not exist is skipped, and every other group is read.** Owner decision (2026-12-17). Taken for an outage, a deleted or moved group would stop every later group at every sync; taken for an empty group, a moved Hosts group would silently remove every prepared Host with their sites.
- **A site whose two groups together exceed the limit keeps its previous names.** A list cut at the thousandth name would leave people out without warning.
- **A site's people are stored as people, but a tablet receives only their names.** A name alone cannot receive a message or be told apart from another with the same name.
- **The person visited has no role.** A third role would mean an account, a sign-in and a page for someone who wants to know one thing: that their guest has arrived.
- **Turning on the second factor requires the password.** With a code alone, anyone at a session left open could enroll their own phone and lock the owner out.
- **The Account page allows five checks of the password or a code in ten minutes.** Owner decision (2026-12-16): 5. The sign-in page's 20 per address would give someone at an open session four times the guesses a user name gets.
- **A directory user has one count of failed attempts.** An Active Directory account accepts its short name and its name with the domain, so a count by typed name alone gives it twice the attempts.
- **An Entra ID sign-in whose code is redeemed counts against the limit per source address.** The service cannot tell its own callback from a made-up one, and Microsoft throttles the registration that also sends notifications.
- **The staff session cookie is `SameSite=Lax`, not Strict.** A Strict cookie is not sent on the redirect back from Microsoft's sign-in; Lax still withholds it from requests another site makes on its own.
- **An Administrator's own row on the Users page works like any other, except for its role and its Disable button.** A sole Administrator who lost the phone can reset their own second factor without root. The role is locked by owner decision (2026-12-16): a role is saved on selection, so one click would end the Administrator's own access.
- **A directory failure is reported by kind, never by the error's text.** An error's text can contain "password" or "certificate" for other reasons.

### Microsoft 365

- **All Microsoft 365 calls use one app registration, authenticated by a certificate generated in the container instead of a client secret.** Owner decision: one registration, least privilege, no licensed user. A secret is copied out of a portal, renewed by hand and left wherever it passed, while the certificate's key never leaves the container.
- **A cloud is defined by its addresses.** Other clouds work without a release for each, and the lab's stand-in is reached the same way, with no test switch in the binary.
- **The Microsoft 365 page checks what the registration was granted.** No portal enforces least privilege, and the token already lists the permissions, so the check costs no request.
- **The Microsoft 365 page includes its own setup steps.** Owner decision: in the admin center's own language and navigation, direct and exact, as Microsoft documented them in December 2026; `docs/MICROSOFT365.md` remains the full guide.
- **Tenant setup is documented, not scripted.** A script would act in a tenant with an administrator's rights, and the lab has no tenant to test it in.
- **The service generates the Teams app.** The manifest and the sending code read one list of notification types, so they cannot differ, and the app's ID is the registration's.
- **The app uses `TeamsActivity.Send.User` from its manifest, not the Graph permission.** `TeamsActivity.Send` lets a registration notify everyone in the tenant; the manifest permission reaches only the people a Teams administrator installs the app for. The app requests no permission to install itself, which would reach everybody's Teams.
- **The notification types are declared.** Microsoft's documentation disagrees on whether the free-text `systemDefault` is out of preview, and a person can turn off free-text notifications only all at once.
- **Email through Microsoft 365 uses the Exchange Online role `Application Mail.Send`, scoped to one mailbox.** The Graph permission `Mail.Send` sends as anyone in the tenant. Costs: it is granted in Exchange Online PowerShell, takes up to two hours to apply, and no token lists it.

### Email and notifications

- **A message is written once, as MIME, for both delivery methods.** Graph's JSON would be a second encoding of the same message; with MIME both methods send the same bytes, and one test covers both.
- **A message is built for the most limited mail client.** Classic Outlook renders with Word's engine, Gmail's apps drop the stylesheet for some accounts, and several clients invert colors. Outlook's conditional comments are passed to the template as values, because the template engine drops comments.
- **A message contains no link.** An unexpected message with a link looks like the forgery staff are trained not to click, and the staff pages are on an internal network.
- **The logo is embedded or left out.** A remote image is blocked until the reader allows it, reports who opened the message, and would have to be served by a kiosk nothing outside can reach.
- **STARTTLS is enforced, and an account's credentials wait for encryption.** Otherwise a relay that stops offering STARTTLS, or a path that strips the offer, would receive every message and the password in clear without a warning.
- **An SMTP session reads at most 64 KB from the server.** The standard library reads a reply of any length into memory, so a hostile server, or anyone on the path before encryption, could stream an endless line into a small container.
- **An address is ASCII only.** A server accepts other characters only with SMTPUTF8, which it need not support, so such a From or alerts address would fail every message.
- **Saving the email settings sends nothing.** A save that tested the server would need an address to test with, and whether a setting was saved would depend on a remote server.
- **A rejection of one message is distinguished from a failing delivery method.** The follower has to know whether to skip the message or stop and report; a relay answering with a policy status (5.7) rejects the installation, not the message.
- **There is no queue: the record is the queue.** An outbox table would be a second list of what happened, with its own retries, cleanup and ways to disagree with the record.
- **A channel stores no position while it is off, and starts at the end.** A kept position would send every arrival of a period without email the moment email is turned on.
- **Each channel keeps its own position, and the two run in parallel.** Owner decision: a person is notified by email and in Teams, both, always. A shared position would let a Teams outage hold back every email.
- **Whether Teams notifications are on is stored with the email delivery settings.** The two channels are one subject to whoever configures them, and one file makes a save succeed completely or not at all.
- **The person a Host picked is copied to `visit_person` at check-in, and the entry is still removed.** Keeping used entries for a day instead would add a state to every query of them.
- **The guest's input decides who is notified of an arrival, and the front desk is the fallback.** A guest who types another name over the picked person is visiting someone else, and a message to the wrong one of two people is worse than one to the front desk.
- **A message is sent within the hour or not at all.** Otherwise a mail server down for a night would announce every evening guest in the morning.
- **Alerts are emailed from the per-minute comparison, and the first comparison notifies nobody.** A message per change would send several in the second a start raises its alerts, and a newly set address would receive alerts everybody knows. `mail_failed` is not mailed because the message cannot be sent.
- **A failing destination is logged once when its alert is raised, and once when it recovers.** A line per retry would write about 1,440 identical lines a day; the alert says that the failure lasts.
- **A channel that is on but has no way to send is a failure, and it is reported.** Email through Microsoft 365 without a registration would otherwise drop each message as if email were off.
- **A person whom Teams rejects raises no alert.** Teams accepts a notification only for a person the app is installed for, which a setup policy takes hours to reach; an alert would be a banner for nobody's failure, and stopping would block everyone after.
- **One failed run does not raise the alert for Teams or the visitor log; a rejection does.** A timed-out or throttled request to Microsoft usually succeeds a minute later; a rejection (a 4xx other than 429) says the request itself is wrong.
- **A server that asks to wait is not called before then, by that follower alone.** Calling a throttled Microsoft every minute prolongs the throttling. Five minutes, where no time is named, still lets a message arrive within the hour, and the cap of fifteen keeps a broken header from stopping a channel for that hour.
- **A message the mail server took and did not confirm is not sent again.** The server may have delivered it, and a retry each minute would give the person a copy a minute for an hour, with nothing to tell them apart; one message that may be lost is the smaller harm.
- **One message, or one visit written to the list, has 20 seconds in all.** One visit can take three calls, and a server that answers each just before its timeout would hold a follower for most of a minute.
- **A raised destination alert is stored, so that it survives a restart.** These alerts come from what a run observes, so each restart, and each automatic update, would clear the banner of a lasting outage, send "alert cleared", then raise it again. A send the shutdown interrupts therefore must not raise it.
- **Settings that did not load raise the alert of what they turned off.** Off is otherwise a choice that raises nothing, so the notifications or the audit trail would stop silently.
- **An error for a rejection contains the server's status and error code, never the text returned with them.** Microsoft's text can quote a person's name or address, and an error becomes part of a log line; a request that got no response is logged without its URL, which holds the person's ID. The registration check, whose rejection names only the application, logs Microsoft's detail.
- **The test notification goes to the Administrator who requests it.** A test to a typed name would let an Administrator put a notification into anyone's Teams.

### Auditing

- **The service forwards its own log; no agent in the container does.** Owner decision. An agent would be a second service to install, configure in a shell, update and monitor, and no page would show whether it runs.
- **Every line is forwarded, with no selection.** A list of lines worth forwarding would be wrong the day a line is added; the log holds no visitor's name, and a collector that wants less filters by severity.
- **The syslog message text is the log line, unchanged.** RFC 5424 structured data is parsed differently by every collector and well by few; JSON is accepted by all, and a byte-for-byte copy compares with the file.
- **An unavailable collector costs lines, and the service counts them.** The queue is capped so that a week-long outage cannot fill a small container's memory, and a line not known to be sent is sent again, since a duplicate can be found and a missing line cannot.
- **Syslog over unencrypted TCP and UDP is offered, with a warning.** Many collectors accept nothing else, and a log that reaches a collector in clear text on an internal network is worth more than one that reaches none.
- **An outage ends when a connection has lasted five seconds, not when one is made.** A collector or load balancer that accepts every connection and closes it at once would otherwise clear and raise `syslog_failed` every minute, each time with two log lines and two alert emails.
- **A recovery is logged only for a collector that connected.** The log is the audit trail and states no recovery that did not happen.
- **The log of staff actions is the request log, by route pattern.** A query string can contain a visitor's name.
- **The log names the account of a failed sign-in, never a name that matches no account.** A rejected password is what an investigation of guessing looks for; a name that matches no account is as often a password typed into the wrong field.
- **The visitor log has one item per visit, holding the visit's current state.** A list of events would duplicate the record, which only this installation can verify; an assessment asks who was here, whom they visited and when.
- **SharePoint keeps every item it receives, purged visits included.** A copy outside the installation exists to outlast what happens here, a purge included, so the tenant's retention governs it.
- **The list includes the guest's email address and the answer to the US person question.** Both are in the export an Administrator downloads, and the SharePoint site's permissions control who reads them.
- **No visits from before the visitor log was turned on are written.** A backfill would be thousands of calls for visits whose retention here may end within days; the CSV export has the past visits.
- **The registration uses `Sites.Selected`, with a site dedicated to the list.** `Sites.ReadWrite.All` would grant every site of the tenant; the per-list permission is not in every cloud and cannot find the site by its URL.
- **The service does not create the list.** Creating a list needs permission to manage the site, more than writing an item, for a task done once.
- **The columns have names of their own.** SharePoint silently renames a new column whose name matches one the list inherits; `VisitorEmail` and `VisitHost` match none.
- **A visit that SharePoint rejects blocks the visits behind it.** Whatever stops one item stops all, since every item goes to the same list with the same permission, and a log with a visit missing in the middle is worse than a late one.
- **Visits are written by the per-minute job, with per-run caps.** Nobody waits for a line in a list, and the caps keep a purge of a year of visits or a slow SharePoint from holding up the minute's other work.

### The staff pages

- **The staff pages have one script, and the server renders every page.** Reloading for every button loses the scroll position and anything typed elsewhere, so the script shows a POST's response in place; it renders nothing itself, so one way to build a page means one test of its content and no route for a fragment.
- **Typed input is never carried into another form.** A field kept while its form changed around it would submit its value to something it was not typed for. A search is left to the browser because a page the script requests is not session activity.
- **Every action is answered with its page and the layout's notice, not a redirect.** Owner decision: one shared code path, made once and made well. A redirect could carry the message only in a cookie or the URL, and a rejected form has to come back with the typed values anyway.
- **An action that did not do what was asked is a problem, also where nothing is damaged.** A green notice over bad news is read as good news. A new kiosk's enrollment code is a card, not a notice, because it must stay readable for ten minutes.
- **A notice about the last action disappears after 15 seconds; a report stays.** A notice that stayed over the corner would hide what is under it.
- **The staff pages follow one writing standard, and their messages read the way other software writes them.** Owner decision: traditional and canonical, not conversational; short, conventional, and wrapping little. A notice is read at a glance by someone who has read a thousand like it.
- **A notice that reports a result reads Successfully or Failed to, the verb and its object.** Owner decision (2026-12-17). A shorter form (Settings saved) let every page name a result its own way; a message that rejects input keeps the form of field validation, because it reports no action.
- **The TLS Certificate page uses the wording of a PKI tool,** because people who handle certificates see those terms everywhere else.
- **The writing standard leaves four things as they are.** The guest's page keeps its own vocabulary. Log lines keep their text, because an operator searches by it. A page's URL does not follow its title, so a retitle breaks no bookmark. The employee a guest visits is the guest's host, the lobby's word.
- **The vocabulary and the two date formats apply to displayed words only.** Routes, form fields, the database, the record's events and the export's columns do not follow them; the export's state column and the visitor log's State column use the status words, from the one function that names a status (`store.State.Words`), so the two records of a visit agree.
- **A staff page writes every time in the reader's own time zone and names no zone.** Owner decision (2026-12-20): a reader takes any time shown as local. Only the browser knows its zone, so the script reports it in a cookie and the server writes the page in it; a browser without scripts gets the first site's. A date stays the site's day, the day a visit belongs to, and a message sent to a host still names its zone, because the server cannot know the reader's.
- **The Web Server page names groups and cipher suites as the IANA registry does,** as browsers and scanners show them, and keeps each row of its status short: what is active, then the last proof.
- **A card that opens is titled by an h2 in its summary; a disclosure inside a card has no heading.** Owner decision (2026-12-20): a procedure needed rarely, such as recovering from a hostname lockout, stays in its card collapsed, and a heading there would split the card's outline.
- **The Web Server page places its seven cards by its own width, and shows TLS 1.2's suites only while TLS 1.2 is chosen.** Owner decision (2026-12-20): the status cards share the first row and each column below stacks without gaps, so neither a wide nor a laptop window is left half empty. The hidden suites stay in the form, so a switch to TLS 1.3 only and back keeps their selections, as the server keeps them.
- **Text on a staff page stays on one line: a wrap is avoided by shortening the text.** Owner decision. A limit goes in the help text, because a label that carries it wraps above a narrow field.
- **Named items are explained in a table, name on the left.** Owner decision (2026-12-16), so that a reader finds an item by its name.
- **A row of the Users table saves itself.** Owner decision (2026-12-16): fast actions without a change of context. The list of sites stays open while several are checked; without script each row has a Save button.
- **The Users page lists at most 100 accounts, and its search runs in the database.** A Host's row has a box per site, so the page grows with accounts times sites (324 ms for 2,002 Hosts at 50 sites, over the time budget). The page chooses its 101 account ids before reading their columns, since SQLite computes columns before sorting; the search folds case through a function registered with SQLite, because `LIKE` folds only ASCII.
- **The Dashboard's list shows the current state of the day, and is not empty on a quiet day.** Owner decision: recent, expected and active visits in one list, always something to see, no expected visit hidden. Fifty of each kind keeps one event from making the page hundreds of lines long.
- **Last Backup shows the file's full location at the destination.** Owner decision: the full path, not the file name, recorded with the result, so a later change of destination does not change it.
- **The changelog link leads to the release's page on GitHub.** Owner decision. The root job reports the repository's address only when it is on GitHub, so another host shows no link, and a credential in the address never reaches the service.
- **Sign-out leads to the sign-in page,** not a page of its own, which would stay at the URL of the page the user left.
- **A staff page's POST has no client-side timeout.** A 64 MB upload or a backup on demand takes as long as it takes, and the server's deadlines end a request that hangs.
- **A multipart form is accepted only by the routes that take a file.** The standard library parses a multipart body only when a handler asks for a field and drops the error, so a form cut off or over the limit would be saved with every field empty.
- **The setup checklist can be dismissed,** permanently and for every Administrator, because an installation may skip a step on purpose.
- **The helpers that re-render a staff page stay specific to each page.** Each builds from different data, and one generic helper would only move that difference into its arguments.
- **Page buffers are reused up to 1 MiB, and cleared before reuse.** Without the cap the Dashboard's polling would hold one exceptionally large page's buffer for good; clearing keeps a one-time code or second-factor key out of the next page's buffer.

### Settings and appearance

- **Nothing is required to start, and the settings file is applied once.** The service cannot refuse to start for want of settings set on its own pages, and a file read at every start would restore a retention period an Administrator had cleared.
- **One function checks every line of typed text, and every name a sign-in source supplies.** A copy that omitted the check would let a control character into displayed text; a directory's names are cleaned on receipt, because a check-in rejects a Host name that breaks the rule.
- **The heading above the agreement is a setting, not part of the published text.** A heading inside the text would make each change of a few words a new NDA version; in return the record does not show which heading a guest saw.
- **The mode is a separate choice.** A look that carried its own mode would change how every tablet displays when only its colors are wanted.
- **Muted text, field borders, state colors and hover colors are mixed to a target contrast, not a fixed proportion.** A fixed proportion gives 4.5 on one palette and 4.1 on another, and a fixed darkening left an orange accent at 3.1 with its text.
- **Every field has a border in the edge color.** A field told from its card only by a slightly different fill fails the 3 to 1 a control's boundary needs.
- **No text is dimmed.** A lowered opacity takes any color below its tested contrast; a section switched off carries the tag Off and keeps full contrast, because an Administrator reads it to decide.
- **The accent is mixed with ink where it is text.** Requiring 4.5 of the accent itself would reject palettes whose accent is a good fill, and would still leave a link in a tinted notice under 4.5.
- **The theme is data, never a CSS rule.** A color is seven characters that parse as hex and every other choice a word from a fixed set, so the Appearance page cannot inject CSS into every page.
- **The stylesheet draws a drop-down list,** because WebKit otherwise draws its own box next to fields the theme has drawn.
- **One vendor prefix, `-webkit-tap-highlight-color`.** Without it a tablet's browser flashes on every tap, and no standard property removes the flash.
- **A logo or a background that cannot be read leaves its slot empty.** A picture is no reason for the service not to start.
- **A background makes each screen a card.** Text placed directly on a photograph cannot be guaranteed the checked contrast.
- **A background video plays on every device, including one that requests reduced motion.** Hidden there, it would leave the page bare with no explanation.
- **Uploaded media are stored as files next to the database, not as rows in it.** A 64 MB video in the database would be in every snapshot and every restore upload.
- **A background video is not paused by script when the page is hidden.** Chrome pauses a muted hidden video by itself, and a script's `play()` on return can be refused by the autoplay policy.
- **A script's budget counts lines of code, and no line is wider than 100 characters.** Owner decision (2026-12-16). Counting every line made explaining the code compete with writing it, and let a script meet its budget with 130-character lines; blank and comment lines are free, and a test fails any line over 100 characters. The budgets are 320 lines for `kiosk.js`, 110 for `admin.js` and 50 for `device.js`. If a script exceeds its budget, the design is wrong.
- **A limit is never raised, removed or met by packing code.** Owner decision (2026-12-17). The line budgets and the performance requirements exist to force simple code, so a change that does not fit is made simpler until it does. A cleanup or a refactor leaves every limit and its test in place.
- **Code reads a setting when it needs it,** through one atomic pointer; the sign-in sources and the backups receive a function that returns the current settings instead of importing the settings package.
- **The binary embeds the icon sprite, not the icon list.** Only the list's test reads it; a second test checks that the library has every icon a template names.
- **The application's logo and the sign-in picture are shown as drawn, and no theme applies to them.** They are the application's identity and look the same everywhere; the stylesheet defines no color for the picture, and the QR code stays the one exception to the rule that every color comes from the theme.
- **The pages around the sign-in use the application's own colors.** Owner decision: the graphics have a very clear design language that an installation's colors beside them, red ones above all, would conflict with. The mode and the corner style still come from the installation.
- **The Staff Sign-in page's fields are larger than on a staff page.** It is the page most often opened on a phone, whose browser zooms the page while typing in text under 16 pixels.
- **The application's name is its own package, and the identifiers do not follow it.** The binary, the account, the paths, the `VISITOR_*` settings, the backup file names and the lab's container tag keep their names, because renaming them needs a migration on every installed kiosk, backups are found by file name and the harness finds its containers by the tag.

### The container and the root job

- **The root job is this binary, as `visitor system`,** not a shell script with `case` patterns and `openssl`: in Go the checks are the ones the page ran, and the unit tests cover them.
- **No free text reaches the web server.** "An Administrator can change anything" and "safely" conflict exactly at a field that accepts configuration text, so there is no such field, and Caddy's admin endpoint stays off.
- **Root accepts only PEM from the service, never blocks on a read, and gives up in time.** A PKCS #12 file sets its own iteration count and a pipe never ends: either would let a compromised service hold the update lock forever.
- **A certificate is accepted only with a key every browser in use can connect with.** Caddy also starts with an Ed25519 or P-521 key, so nothing would roll back, but no Chromium browser accepts either, and a root shell would be the only way back. Keys generated here, for a CSR or a self-signed certificate, are ECDSA P-256 or RSA 3,072.
- **The root job watches for requests during its minute, in a separate process.** A root daemon would be a second thing that starts root's code, and BusyBox's cron sees a 57-second start end too late, so the job would run every other minute.
- **An offered certificate is taken only with a request not yet answered.** The service writes the certificate before the request, so a run between the two writes would answer the wrong request with the refusal, where no page looks. The serial is a first line, which a PEM reader skips, because a rolled-back release refuses a request with an unknown field.
- **A request from a newer release is neither read nor overwritten.** Read as the defaults, the first change on a rolled-back installation would save them over the real choices, and the default update schedule would bring the newer release back that night.
- **An unreadable request counts as unanswered, under a serial no request has.** A failed request is then not retried every minute, and removing the file restores the defaults within a minute.
- **Only root can read the repository's address and the update run's copy.** The address can contain a password, and the copy is the whole source of a possibly private repository.
- **The web server does not log a failed request (`exclude http.log.error`).** Caddy's error logger writes the URL and the `Referer`, so a search reloaded while the service is down would leave the typed name in `caddy.log`, which no retention period covers.
- **One resolver decides every web server policy.** The page's validation, its Preview, the generated Caddyfile and the root job all call `system.Web.Resolve`, so what the page accepts is what the root job applies; the root job resolves again with the installed Caddy, because the service's view can be stale or compromised.
- **A change that may shut out its browser waits for that browser's confirmation, and the root job undoes it without one.** The health check proves only that Caddy answers on the loopback address, while such a change can lock out the only Administrator. Three minutes is enough to press the button and short enough that a locked-out lobby tablet is back without anyone at a console.
- **The files in force are journaled before anything changes, one generation deep.** A crash between placing the files and proving them would otherwise leave an unproven configuration with nothing to return to; a change waits for the previous one's confirmation, so one generation is enough.
- **The root job proves the served policy with its own TLS client.** A successful handshake also passes with a group that should be gone, a TLS 1.2 suite still accepted or the wrong certificate, and an upgraded Caddy changes what is served without any request.
- **Prefer post-quantum is a claim the root job checks, not an order it sets.** Go's TLS server ignores the configured order of groups and prefers a hybrid group whenever the client offers one.
- **FIPS 140-3 mode needs evidence from the installed program.** A certificate covers one module version built one way, so the mode is offered only for a Go Cryptographic Module version with a CMVP certificate (v1.0.0, #5247; v1.26.0, #5581). Alpine's Caddy uses Go's development module, and a Caddy built here would be a program no package update maintains.
- **The P-256 and P-384 hybrid groups are shown and disabled.** Caddy 2.11 does not know their names; the root job tries each name with the installed Caddy after every upgrade, so they become selectable with no change to the kiosk.
- **Choices that failed, or that no browser confirmed, are not tried again by an unrelated request.** Every request carries the web server's choices, so retrying them would restart the web server, and undo, each time the Updates page is saved.
- **The certificate warning is a fifth of the certificate's lifetime, at most 30 days, and the root job raises it.** A fixed 30 days flags a 47-day certificate for most of its life, and the update run checks only when updates are on.
- **The service is started through `su`, with its output piped to a logger that runs as root.** `supervise-daemon` opens a service's log after it has switched user, and the service must not be able to alter its log.
- **The supervisor never gives up, and a second instance waits for the first one's lock instead of exiting.** A restore or a reset relies on the supervisor to restart the service, and a second instance that exited would log a failure every two seconds for as long as the first runs.
- **A job that panics has failed, and the service keeps running.** A fault caused by a response from Microsoft, a directory or a mail server would otherwise end the service at every start, and the update's health check could pass between crashes. Every lock is held with `defer`, so a panicking job releases it.

### Certificates from Let's Encrypt

- **Opt in, and the private CA stays the default.** Most kiosks run on an internal network, where the organization's own CA, the CSR and the import are the right path.
- **Three validation methods, chosen by the Administrator, DNS-01 the default.** Owner decision (2026-12-19): build for all methods and let the Administrator choose. DNS-01 needs outbound connections only, HTTP-01 suits a kiosk whose port 80 the internet reaches, and DNS-PERSIST-01 needs no DNS credential in the kiosk.
- **TLS-ALPN-01 is left out.** Owner decision (2026-12-19). The CA would connect to port 443, which Caddy holds: answering would take Caddy's ACME handler, which writes configuration and keys past the root job's proof, or stopping Caddy for each order.
- **Every DNS provider lego has, its credentials written by root.** Owner decision (2026-12-19). For RFC 2136 the guide puts the challenge record in a validation zone of its own, the target of a CNAME from `_acme-challenge`, with a TSIG key that may write only TXT records there, so a leaked key cannot change the organization's own records.
- **An external account binding for a CA that demands one.** Owner decision (2026-12-19). Let's Encrypt does not use one.
- **DNS-PERSIST-01 is built, marked preview.** Owner decision (2026-12-19). It is an IETF draft that Let's Encrypt offers in staging only and Google Trust Services in production.
- **lego, the Alpine package, is the client.** It is built by Alpine, updated by the same `apk upgrade` as Caddy and speaks RFC 2136 itself; ACME in Go would mean a seventh module or a hand-written JWS and order flow, and certbot would bring Python. Refusing another major version makes a change of flags fail a test, not a renewal.
- **Root provisions the credentials, and only the client's own user, `visitor-acme`, reads them.** A page that took a credential would put a secret in the service's reach for something set once.
- **Nothing is accepted on the Administrator's behalf.** The subscriber agreement is the Administrator's to accept, so the first test stops at the CA and shows it.
- **Renewal is lego's decision, once a day.** lego follows the CA's renewal information, and the random delay keeps kiosks from reaching the CA together.
- **An ordered certificate is installed through the same path as an imported one, and the certificate in force is never discarded.** One path keeps the confirmation and the proof for every certificate.
- **The alert waits a day.** A renewal is due with a third of the lifetime left, so a day of failures still leaves weeks, and a single failed run is usually the CA or the network.

### Updates and releases

- **The Go version and the processor level are part of a release's name.** A rebuild after a Go update, or on another processor, is then a release like any other, and the previous one is kept.
- **A release is built for the level of its own processor.** Owner decision: whatever is compiled is compiled for the hardware it runs on. No handler measured faster at v3 or v4; the cost is that a container moved to a lower-level processor is down until root's daily job rebuilds the release, a day at most.
- **The update script is among root's daily jobs, and that start only rebuilds.** The root job is the release's own binary, so a release that does not start stops it too. The daily start upgrades no package and installs no newer tag, because an installation that keeps automatic updates off for change control did not agree to them after a move to another host; it still records a newer release that failed here, so that its alert stays raised.
- **The daily start goes on after a failed fetch, and still ends as failed.** It is the only thing that can bring back a kiosk whose release does not start, and a repository the new host cannot reach yet would leave the kiosk down another day.
- **The update run removes lock files from its copy of the repository before it fetches, and its fetch starts no housekeeping.** A fetch ended by a power cut leaves a lock file that fails every later fetch; with `gc.auto` and `maintenance.auto` off no git process outlives the fetch, so a lock found under the run's own lock belongs to no one. The copy is not made again after a failed fetch, because a moved tag must keep stopping the run.
- **The update schedule's random delay is chosen from a fixed list,** like every other choice passed to the root job, so root never reads a number someone typed.
- **Only a release that was switched in and failed the health check is recorded as failed,** and it is never tried again; otherwise it would be built, switched in and rolled back on every run.
- **The health check requests Caddy on the loopback address and does not verify the certificate.** The request never leaves the container, and the certificate is checked separately. The root job writes the hostname to a file, because the settings file only seeds a new installation.
- **A run that gives up on the lock ends with exit code 75 (temporary failure), not 0.** Provisioning waits for the run it starts and would report "done" for a run that never started.
- **A check is the update run with no action taken, not a second program.** What `--check` reports is what Update now builds.
- **The update run's output is written for a reader.** Owner decision: canonical, conventional console output, read like an installer's, with no line that wraps on the page. The page also recognizes the last lines of releases before 0.17, because the run that installs a release is the previous release's script.
- **Whether an upgrade replaced Caddy is detected by its program file's inode, size and modification time,** not a checksum: reading its 60 MB twice was most of the cost of a run with nothing to do.
- **The update run always ends on its own, and reports the outcome.** It holds the lock the root job waits for, and a release's tree is written to a file before it is unpacked, because a pipe hides an archive that stopped halfway. Owner decision (2026-12-18): a run cut short between the switch and its verdict leaves a file for the next run to finish, or an unverified release that does not start would stay current with no root job to run again.
- **The container has 2 cores and 1 GB.** The build peaks near 750 MB in its own cgroup, about 0.7 GB of it the compiler's own memory, which leaves about 200 MB without swap; at rest the service uses about 16 MB and Caddy about 42 MB.
- **The build runs at the lowest priority (`nice -n 19`), and the container is sized by `cores`, not a CPU quota.** At the default priority a light request during a build took 5.9 ms at the 99th percentile against 4.2 at the lowest, with no slower build. Under a Proxmox `cpulimit` the service is throttled with the build (about 40 ms) and priority cannot help.
- **The release script is the gate, and there is no Git hook:** the workstation has no Go. The tag means "this commit passed", which is all a signature on the tag would attest.
- **The release script accepts a check and an end-to-end run that passed on the same commit within a day.** Running both again costs ten minutes for no new evidence; a pass expires after a day because the lab installs the packages and Go patch release of the day.
- **Every release has a page on GitHub, and the release script creates it.** Owner decision: whoever runs a kiosk reads what a release changed where it is published. The credential is the one git pushes with, so the workstation needs no other tool or secret.

### Backups

- **Snapshot files are not expired by age.** Owner decision (2026-12-16). Each is named for its weekday and replaced a week later, so no clean-up code is needed.
- **A snapshot is one `VACUUM INTO` on the single write connection.** Owner decision (2026-12-16). Check-ins wait while it runs (0.35 seconds for 104 MB), while a second connection with write access would weaken the single-writer rule; reconsider if a database reaches several gigabytes.
- **A failed snapshot leaves nothing behind.** SQLite leaves its partial output in place: guest details in a file that is not a backup.
- **The SMB password is stored only while SMB is the destination.** Otherwise a password no backup reads stays on disk, reported as saved, with nothing on the page to remove it. Clearing the SMTP username deletes that account's password the same way.
- **Auditing clears the backup notice, as a backup destination does.** Owner decision: a log at a collector or the visits in a SharePoint list are stored elsewhere. Accepted: forwarding the log alone also clears it, although the log restores no visit; narrowing the rule is one condition in `unkept`.
- **A restore keeps this installation's tablets.** An enrollment is a fact about the lobby today, and a restore must not bring a revoked tablet back.
- **A start that fails right after a restore leaves the followers where the restored database had them.** Owner decision (2026-12-18): accepted. At most the last minute before the snapshot is sent or written again, and closing the window would move the keys of two packages into the store's replacement.
- **A test of every column checks what a restore and a reset carry over.** The statements that copy tablets, sites and settings list their columns by hand, since one shared list would need a role per column per statement; the test fails a migration that adds a column until it is carried over.
- **The database a restore or a reset replaces is kept as the closed file itself, with its write-ahead log where it could not be read.** A copy made through SQLite needs every page readable, and a restore is the remedy for a database that cannot be read to its end, which may hold committed visits in the log alone. The copy before a migration is a snapshot, because the database is open then; a start stopped while applying what is staged leaves it staged.

### The dependency budget

Each direct module costs less than the code it replaces:

- **`modernc.org/sqlite`:** SQLite without cgo keeps the binary static, at the cost of a large module and a large `vendor/`.
- **`github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`:** token validation must not be hand-rolled.
- **`github.com/go-ldap/ldap/v3`:** a hand-written LDAP wire format is the greater risk.
- **`rsc.io/qr`:** a QR encoder is not worth writing by hand, and this one has no dependencies.
- **`software.sslmate.com/src/go-pkcs12`:** the standard library cannot read PKCS #12, and the frozen `x/crypto/pkcs12` reads only the old ciphers, while Windows and OpenSSL write AES.

**The backup's SSH and SMB transports and the ACME client are system programs, not modules.** Writing the transports in Go would cost two more modules; lego is an Alpine package.

### The lab

- **Each VMID has a fixed MAC address, and the lab template's DHCP client identifies itself by that address alone.** Alpine's dhcpcd otherwise sends a DUID made from the MAC address and the time of its first start, so each container created again takes a new lease until the pool runs out; the template sets `duid ll`, and leases are kept on destroy for the next container with that VMID.
- **The tests of a package run in parallel, on a builder with 16 cores and 8 GB of memory.** Owner decision (2026-12-16; 16 cores on 2026-12-18). A test's time is almost all processor time, and more cores help only when the largest packages' tests run side by side. The kiosk page's browser tests stay serial: in parallel they gained nothing.
- **The tests run in a random order.** Owner decision (2026-12-16). A test that passes only after another, or only alone, is wrong about the code, and a fixed order hides it.
- **A test's database is a copy of one migrated database.** Running every migration for each new database took a third of the staff-page tests' time.
- **The race detector's pointer check is off for the SQLite library only.** In machine-translated C it checks nearly every line, cost a third of the test time, and tests no code of this project.
- **The coverage floor is 85%.** Owner decision (2026-12-16). It only stops new code arriving without any test; a higher floor would invite tests written for the number.
- **Fault planting measures the tests, and is not part of the check.** Owner decision (2026-12-16). Its result is a list a person must read, since a fault that changes nothing observable looks like a missing test, so it has no floor; `scripts/lab/mutator` describes the method.
- **A test can make one statement of its database fail.** Owner decision. A real SQLite file does not fail, a stand-in for the store tests only the caller, and a trigger can fail a write but not a read. A test holds that only tests call `store.OpenWith`.
- **A test holds each released migration to the schema it was released with.** An edited released file would leave installed kiosks with one schema and new ones with another; a new migration adds its line to `made` in `internal/store/schema_test.go`.
- **In a browser test, a delay of 30 seconds or more runs 50 times faster and a shorter one 10 times faster.** One factor for every timer either leaves too little time to act within Undo's five seconds, or keeps the test waiting on the 30-second poll and the 60-second idle reset.
- **The harness commands take turns, and the builder makes room before each.** They share one builder with an 8 GB disk and one `/src`, so two at once would replace each other's tree; Go removes a cache entry only after five days without use, too late for this disk.
- **The builder keeps `vendor/`, and a harness command sends the rest of the tree.** `vendor/` is 97 percent of the tree and changes only with `go mod vendor`.
- **A harness command that cannot read a container stops, and creates nothing.** Taking a failed read for "not the harness's container" can end in a second builder with a new lease.
- **The updates scenario starts from the previous release.** A release reaches an installed kiosk through the previous release's update script, in a container an earlier `provision.sh` made; a kiosk provisioned from the working tree would pass even when the release needs something only the new `provision.sh` makes.
- **The end-to-end run executes its scenarios in parallel.** Nearly all of the run waits for what a real installation waits for, and overlapping the waits keeps every scene where shortening them would test something else. Two kiosks do not update by themselves, because a due schedule would follow the broken release the updates scenario tests, and containers are requested one at a time, because two concurrent searches for a free VMID find the same one.

### The documents

- **The guide states only what the code cannot state for itself.** It is read before every change, so its length is paid each time, and each second statement of a fact is one more to keep accurate by hand.
- **The guide lists the kinds of proof that must stay, not each case of them.** The cases are the tests, each named for what it proves. Removing a kind requires an entry here; adding or removing a case within a kind does not.

## Left out

The scope of version 1 is in the design's "Scope and principles"; signed releases and a CI system are among the trade-offs above. Also left out:

- **A client certificate for the kiosk to present to the collector, and a list of collectors.** A client certificate is the next step once a collector requires one, its key generated here as the app registration's is. Forwarding to a second collector is the first collector's job.
- **A SharePoint list per site.** One list has a column for the site, and SharePoint makes a per-site view of it. One item per event, and a list created by the service, are left out for the reasons under "Auditing".
- **TLS-ALPN-01, Caddy's automatic HTTPS, wildcard and IP address certificates, and automatic revocation.** TLS-ALPN-01 and Caddy's own ACME would make Caddy write its configuration and keys past the root job's proof; a wildcard covers names nobody asked for; Let's Encrypt's IP address certificates last six days. Revoking is for a person who knows the key was exposed, with the CA's own tools.
- **Email through Microsoft's SMTP service with the app registration's credential.** It needs a token for another audience than Microsoft Graph's and, as Microsoft's guide configures it, full access to the mailbox.
- **A notification that an expected guest's entry was removed, and the purpose of a visit in any message.** A removed entry is either entered again or was a mistake. The purpose is the guest's own words, and a mailbox would be one more place that stores them.
- **A tab, a bot or a chat in Teams.** A tab would frame a kiosk page on a network a phone is not on, and a chat message needs a bot at an address Teams can reach. If a phone does not show the activity-feed notification, a bot is the next step and a separate decision.
- **Teams for a front desk or for alerts.** A Teams notification goes to one account's feed, while a front desk is an address several people read and alerts go to a mailbox or a ticket system.
- **A dark-mode message, and a reply-to address.** A message is light and declares it, so a client that inverts it finds no pure color to get wrong; dark colors of its own would be a second layout to keep within the rules. Replies go to the sending mailbox.
- **HSTS, the other security headers and an access log as settings.** The headers belong to the service and are tested with it, and an access log would store search URLs that contain visitors' names.
- **A choice among TLS 1.3 cipher suites, or of the order of key exchange groups.** Go does not allow configuring the first, and its server ignores the second.
- **Setting the container's clock (its time zone) from the staff pages.** Provisioning sets it from the first site in the settings file.
- **A live preview of a palette.** The server computes the theme from three colors, and a preview would need a second implementation of that computation, in script.
- **An index in place of the value the purge keeps in memory.** The details and their check-in time are in different tables, so no index finds the oldest visit with details; a check-in time column on the details needs a backfill and a second code path for rows an older release writes after a rollback, and checking only the newest check-in older than the period fails once the clock is set back by more than the period.
- **Search as you type.** It would send one request per keystroke for what pressing Enter already does.
- **WebP and AVIF, the organization's logo on the staff pages, cropping or dimming a background, the media files in a backup.**
- **A check of the iteration count (rounds) in a PKCS #12 file that an Administrator uploads.** Only an Administrator can upload one, and root never reads one.
- **The SSH host keys of the repository's host in a release.** Owner decision (2026-12-18). A kiosk following a private repository over SSH gets the keys once, at setup, in `/etc/visitor/known_hosts`; keys in a release would let a release decide which host the next fetch trusts. A replaced key fails the fetch, and the new key is written by hand.

## What the lab cannot show

- **Any browser other than Chromium.** The browser tests drive Chromium, the engine of Chrome and Edge. Firefox passed a basic manual test; Safari is untested.
- **FIPS 140-3 mode on a real build.** No Alpine package of Caddy uses a validated Go Cryptographic Module, so the lab shows only that the mode is refused with the stock package; a validated build is tested with the build information it would report, and the ChaCha20 refusal with a stand-in.
- **Let's Encrypt, DNS providers' APIs and DNS-PERSIST-01.** The end-to-end run issues through Pebble, set to demand an external account binding, by DNS-01 (BIND as the delegated zone's name server, a TSIG key limited to its TXT records) and by HTTP-01, and installs the certificate on the real Caddy. Only Let's Encrypt shows its real chains, CAA checks, rate limits, Retry-After and ARI renewal; only the organization's DNS shows that its name server accepts the key's updates and how fast its secondaries serve them. lego's other providers call vendor APIs the lab has none of. DNS-PERSIST-01 needs a Pebble newer than Alpine's 2.8.0 and rests on unit tests.
- **Browsers through the real Caddy under each post-quantum mode.** The end-to-end run connects with Go's client as a classical-only, a hybrid-capable and a TLS 1.2 client. Current Chrome, Edge and Firefox should behave as the hybrid client; an older browser or a TLS-inspecting proxy behaves as the classical client and is refused under Require post-quantum.
- **A person using the real tablet.** The 60-second check-in target applies to a guest using the production NDA text on the lobby's device.
- **GitHub itself.** The lab's repository stands in for it, over SSH with a key and over HTTP without one. The first kiosk set up from GitHub proves that fetch.
- **Entra ID and Microsoft Graph themselves.** The stand-in speaks the same protocols and fails each sign-in check in turn. Only a real tenant shows that the uploaded certificate is accepted, that admin consent grants the two permissions and how soon a token includes them, the GCC High endpoints, that `onprem_sid` arrives in a token, and that Exchange Online lets the registration send as the one mailbox by its role, in each cloud.
- **Real mail clients.** The tests hold a message to rules known to keep it intact in Outlook, Gmail, Apple Mail and others. The proof is the test message, opened in each mail client the organization uses.
- **Teams itself.** Only a real tenant shows that its Teams accepts an app with no tab and no bot, that a setup policy grants the permission to send and how long that takes, the status code for a person without the app (403 assumed, 404 for an unknown person), what tapping a notification opens, and whether a phone shows a push notification. The proof is the test notification, on a computer and on a phone.
- **A real collector.** The stand-in accepts RFC 5424 messages framed as RFC 5425 specifies. Only a real collector shows that it accepts that framing over plain TCP, how it parses a JSON line, and what it does with a line of several thousand bytes.
- **A collector that closes connections on purpose.** The test's listener accepts a connection and closes it. A collector that holds a connection open and reads nothing looks like a working collector.
- **SharePoint itself.** Only a real tenant shows that the guide's commands create the list and the grant as written, in each cloud; that a column keeps its name; that a search by title is accepted with the guide's index; that a null date clears an end time when a check-out is undone; how long a new grant takes; and whether SharePoint can import the CSV export, whose headings are not the list's internal names.
- **Active Directory itself.** Only a domain controller shows the matching rule for nested membership (`1.2.840.113556.1.4.1941`), the bitwise test on `userAccountControl`, the limit of 1,000 entries per search, the `noSuchObject` answer for a distinguished name that names nothing, and validation of its certificate against the pasted authority certificate.
- **A list of a thousand names on the tablet's own browser,** and a background video on it: its decoding cost, and whether it resumes by itself when the screen comes back.
- **The icon a real Chrome fetches, and the size of the page with zstd.** The headless browser fetches no icon, and no test compresses with zstd without a dependency. With gzip, the first load with 1,000 synthetic names is about 15 KB; real names compress less well.
- **Caddy and a download cut short.** Only a check through Caddy shows that, with compression on, Caddy ends the response when the service's body stops short of its declared length, and how a browser shows the cut-off download.
- **What the tablet's Chrome does with Caddy's empty 502.** While the service restarts, Caddy answers the page request with an error status and no body; the browser tests drive the attention page's retry, not that moment on a tablet.
- **Not covered by a test:** verified by reading the scripts are the update run's wait for its lock and its exit status after giving up; the daily start's rebuild after a move to a lower processor level, and its going on after a failed fetch, a moved tag or a `main` that moved backwards; a release whose Caddyfile Caddy rejects or whose script the shell cannot parse; a signal that ends the run; tags that sort differently as text; the run's report on a full disk; a provisioning run cut short between two files; provisioning's notice that its clone's repository is not the kiosk's; Caddy's start after its package changed; the service's stop; and the log rotation. Also untested: four small behaviours of the tablet's script, and, in the staff pages' script, Copy against a real clipboard and the browser's prompt when a changed form is left.

## Before production

The code waits for none of these. Each is for the organization to settle.

| Item | Why it matters |
| --- | --- |
| GitHub rules | `main` rejects force pushes and deletion, and `v*` tags cannot be moved or deleted. Multi-factor authentication on the account. |
| NDA wording and acceptance | Whether a tap on I agree next to the guest's displayed name, recorded with time, version and hash, meets counsel's standard, and whether the guest should receive a copy. |
| The US person question | What a host does when a guest answers no. The wording on the tablet is part of the product and no setting changes it (owner decision, 2026-12-17); what follows from the answer is the organization's own procedure. |
| Retention period | It has no default, and nothing is purged while it is unset. Its basis must account for every place a purged visit's details remain (Retention in the design's "Operations"), the SharePoint visitor log and the mailboxes of the people notified included. |
| Tablet management | A dedicated kiosk device, or a standalone kiosk browser, that keeps cookies across a restart. |
| Tablet's browser | Autofill and saved form entries turned off by the device's management. Chrome ignores `autocomplete="off"` for a name, email or address, so one guest could be offered what another typed. |
| Tablet network | The tablet reaches the kiosk on TCP 443 and its own update services, and nothing else internal. |
| Certificate | Its lifetime and template at the organization's certificate authority. |
| `latest-stable` | Whether unattended upgrades to a new Alpine release meet the organization's change control. |
| Backup destination | A location inside the organization's boundary, an account that can write to only one folder there, and the firewall rule to it. |
| Sign-in sources | For Entra ID, the app registration as `docs/MICROSOFT365.md` sets it up. For Active Directory, a read-only account, the two groups, a group per site, the authority certificate and the firewall rule. The first sign-in against the real source is its test. |
| Notifications and auditing | The firewall rules from the container to the SMTP server and to the syslog collector, each one host on its configured port. The test email and the first line the collector receives are their tests. |
