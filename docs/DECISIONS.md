# Decisions

Why the kiosk is the way it is. [DESIGN.md](DESIGN.md) says what it is; this page says what was chosen over what, what each choice costs, what was left out, and what an organization settles before production.

A change to a **must** of the design, to its routes, settings or limits, or to the dependency budget gets an entry here, in the section it belongs to, with its reason. The page states what stands and is not a history: an entry that stops holding is rewritten or removed.

## What leads

Simplicity, elegance and performance lead. The design is safe, modern and secure, and never a large project: where a requirement can be met with what exists, nothing is added.

## Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| Releases are not signed. | The repository is the one trust root: whoever can push to it ships code to every kiosk. The GitHub account's sign-in and the rules on `main` and the tags guard production. |
| A kiosk fetches its repository over HTTPS with no credential. | The source is public, and so is the fact that an organization runs it. Setup needs no key, which makes it three commands. A private copy takes a deploy key. |
| The container builds each release itself, with no CI. | A compiler and git on a production host. The build runs as its own user, offline and with cgo off, so it runs no code of the modules it compiles. |
| No alert is pushed to anyone. | A fault is seen when an Administrator next signs in, and a container that is down when a guest cannot check in. A monitor can be pointed at `/healthz` at any time. |
| Only the database is backed up, never the container. | A rebuild from a snapshot loses the visits since it. A broken system package has no automatic way back: the lobby is on paper until a person acts. |
| The container follows Alpine `latest-stable`. | A new Alpine release arrives untested against the kiosk. |
| Backups are off until an Administrator chooses them. | A new installation has no backup at all, and says so on every page. |
| A restore and a reset exist, against an append-only record. | An Administrator can replace the record, even with a database whose chain was rebuilt from the start, but never unseen: the new chain's first event names the head it replaced, the log names who did it, and the replaced database stays on the container for seven days. A root-owned switch to set first would guard better, and would bring back the shell access the page spares. |
| The check-out list and the expected guests are on the tablet. | Anyone in the lobby sees first names and last initials, can check out a visit that is open today, and can read the name, company, host and purpose a host entered for an expected guest. After the 15 seconds of Undo a wrong check-out stays in the record. |
| The tablet suggests the names of a directory group, from a list in the page. | The page carries up to 1,000 display names of staff into a lobby, whole, which spares a route, a script and a request to filter them. The Hosts of the site alone would expose less. |
| The first account is `admin` with the password `password`. | Everyone knows the password until the first sign-in. The account reaches one page until it has a password of its own, and `/healthz` and every Administrator's page carry `default_password` until then. The alternative was a one-time setup code printed by provisioning. |
| A second factor is offered, and required only where an Administrator turns the switch on. | An account without one is a password alone, held to five tries in ten minutes. |
| The sign-in limit counts names as well as addresses. | Someone who can reach the sign-in page can keep a name locked out. The count is in memory, another source still signs in, and root has the way back in. |
| Plain LDAP can be chosen. | Names and passwords then cross the network unencrypted. LDAPS is the default, the page warns for as long as the choice stands, and no setting keeps LDAPS and skips the certificate check. |
| A Host's sites are assigned in the app, person by person. | A Host is managed in two places: the source for the role, the app for the sites. |
| The users are in the database. | A snapshot carries password hashes and second-factor keys to wherever backups go, beside the visitors' details. In return a rebuilt kiosk gets its users back with the restore. |
| The certificate's key is readable by Caddy's group. | Caddy does not run as root. |
| `doas` and `unix_chkpwd` stay in the container. | They come with the template and with a dependency of the SMB client. Removing them would be undone or broken by the next upgrade, and no account can use them. |
| Root can do anything. | It can rewrite the log and the database. The anchors that survive it are outside the container: a head an Administrator wrote down, a printed visit record, a snapshot at the backup destination. |

Never to be done: the database in a Git repository. History would keep every purged visitor for good, and the data would leave the organization's boundary.

## Why it is built this way

### The record

- **A visit's state is read from its newest event that is not a purge.** No state is stored.
- **Removing a site closes the visits still open there,** as the system and in the removal's own transaction. Midnight's close goes through the sites there are, so such a visit would have stayed open for good, and a removal that asked for every guest to be checked out first would hold an Administrator to the lobby.
- **A published NDA text is held to the chain by one event of its own.** The text lay outside the chain: whoever could write the database file could replace what a guest agreed to, and Verify still called the record whole. The event names the version and holds the digest of its text, so nothing is copied into a visit's rows and the canonical format stays as it is. A record without any such event is taken as one from before, since a restore refuses a file that fails Verify and every earlier backup would otherwise be refused; its texts are recorded as they are at the first start, which is all that can still be said of them.
- **A purge empties the write-ahead log.** `secure_delete` overwrites the row in its page, and the page as it was before stays in the log until a checkpoint.
- **Whose site a visit is, is asked where the visit is closed.** A staff check-out of another site's visit is refused inside the write that closes it, and answers as a visit that does not exist does. The page used to read the record first and close the visit in a second step, with the question asked between them.
- **A staff check-out is its own event type, without a kiosk.** Who did it is in the log, which the service cannot alter. The host stays text, and an expected guest stays outside the record: no visit depends on a directory entry or a form that may be gone tomorrow.
- **An expected guest's id is random text, and an entry is never edited.** A row number is handed out again, and a tablet that still showed yesterday's list would use up somebody else's entry. Removing and entering again is one form less to keep right.
- **Prepared statements are not kept.** A check-in is answered far inside its budget without them, and keeping them would be a struct of statements and their closing for no gain.
- **What the scheduler asks every minute is asked of the read pool.** The close at midnight and the purge open a transaction on the one write connection only once they have found something to write, so a check-in never waits behind a look that finds nothing. The one thing asked of the write connection every minute is the purge's checkpoint of the write-ahead log, while a retention period is set: it keeps no state to get wrong, and it moves nothing while the log is empty. Neither look grows with the record: the close remembers, in memory, how far it looked through a site for a midnight, the purge starts from the details that are still there, and a test holds each to its query plan.
- **A page of the newest visits is read from the end of the record.** With a site named, SQLite would otherwise sort every visit of the site to show eight. The home page counts its day in the database and loads no visit to count it.

### The tablet

- **A check-out that cannot be done never says why.** Another site's visit, another day's, a closed one and one that does not exist all answer alike, so the tablet learns nothing.
- **A page load is four requests:** the document, one stylesheet, one module and the icon. Without the icon's link a browser asks for `/favicon.ico` anyway.
- **A page's hour is counted from its load,** not from the last touch: a lobby that is never idle for an hour would keep yesterday's names.
- **A background makes each screen a card.** Text straight on a photograph cannot be held to the contrast the look was checked for.
- **A background video plays on every device,** also one that asks for fewer animations: hidden there, it left a bare page with no word of why.
- **Uploaded media are files beside the database, not rows in it.** A 64 MB video in the database would be in every snapshot and every restore upload.

### Staff, roles and sign-in

- **OpenID Connect for Entra ID, LDAP for Active Directory, local accounts. No SAML:** it does against Entra ID what OIDC already does, and brings an XML signature library.
- **A sign-in is one form:** name, password, and a code that an account without a second factor leaves empty. A second page would need a half-signed-in state.
- **The way back in is a file and a restart, by root.** Startup is the only code that touches the database, and a command of the binary would run as the wrong user.
- **Why a directory did not answer is a kind of error, never its words.** The sign-in sources page says that the reader's password is wrong, or that the certificate is not trusted, where the connection itself named that failure. It used to look for the two words in the error's text, which a server's own message or a name in it can hold as well.
- **The log of staff actions is the request log.** It names the route's pattern and never the URL, since a search can hold a visitor's name.
- **One Save for the users table.** A button per cell makes an afternoon of clicks out of one change of duty. A promotion is applied before a demotion, so that trading the last local Administrator in one save works. What acts on one account and cannot wait for the rest stays a button on its row: a password, the second factor, disable and enable. A row keeps every button, disabled where it does not apply, so that rows line up.
- **One script for the staff pages, and the server renders every page.** The script follows a run as it writes, asks before a revoke, copies a value, keeps a table of edits from a stray click, and shows a post's answer where the page stands, since a page that is loaded again for every button loses the reader's place, the cursor and whatever was typed elsewhere on it. It renders nothing. An answer can change the navigation, the notices and the look, and some answers exist once (a kiosk's code, a second factor's key), so every answer stays the whole page the server renders for a browser without script, and the script makes the page that is shown into it, changing only what differs. There is one way a page is made, one test of what it holds, and no route for a part of one.
- **What was typed is never carried into another form.** A form that was typed into and comes back different is replaced whole and not altered: a field that stayed while its form changed around it would send what was typed to something it was not typed for. A post that would leave a guarded form's typed changes behind is the browser's to send, as a link is, because only the browser can ask without the page having words for it. A search stays the browser's as well: a page a script asks for is no use of the session, so a search sent from the script would sign out the person who is searching.
- **One way to answer an action: its page, and the layout's notice.** The owner's rule: converge shared code paths, make it good, make it once. The staff pages had grown three ways: a notice at the top of some pages, a problem inside the form on others, and a redirect that said nothing on the rest, each page with its own copy of the markup. Now the layout prints the notice, one function writes every answer, and the status code decides whether it reads as a problem or as done, so that a refusal and a success differ in nothing else. The answer is the page itself and not a redirect to it: a redirect has nowhere to carry the words but a cookie or the address, and a refused form has to come back with what was typed in any case. That has a price in a browser without script. The answer stands at the action's address, so loading it again asks before it sends the form a second time, and the one page that loads itself again names its own address to do it. Damage that the database's check finds answers 500, as a backup that failed does, since the code is what says a problem.
- **What the staff pages answer is short and conventional.** The owner's word: shorten the text sent to admins and hosts, reduce word wraps, and make the language more conventional. The answers had the voice of these documents (has to be, is needed, is not right, the look, takes), which reads as a statement here and as odd in a notice, and many ran to three lines of the corner they lie over. They are written now as other software writes them, since a notice is read at a glance by someone who has read a thousand like it, and what says the same thing has the same words wherever it is said. The alerts on an Administrator's pages and what root's run answers follow. The tablet's words for a guest are not these and stay as they are, and so does the text a page is made of.
- **What the last action answered goes by itself after 15 seconds; a report stays.** The owner's rule: a notice that lay over the window's corner until the next action was in the way of what it covered. The stylesheet ends it, so it holds without script, and the pointer resting on it holds it for whoever is still reading. The script only says it anew, since the same words twice in a row would otherwise never show again. A Verify report and the warning that no NDA text is published are not answers to wait out: they stand inside the page until the next action.
- **An action is said once: by the notice, and by no line in the page beside it.** The owner's word: where a save set both a message in the page and the notice, it is the notice alone. Three places did. The Web server, Certificate and Updates pages said under the notice that a change was waiting to be applied, which the notice had just said in its own words; the page still follows the wait, by an element nobody sees with script and by reloading without, and says only what root's run answers when it refuses. The Sign-in page listed what the save learned of each source in lines of its own; they are the notice's sentences now, with the suggestion groups in one sentence instead of one a site, and where a source did not answer the notice is a problem although the settings are stored, since a green notice over bad news is read as good news. Such a save answers 502, the code of a gateway whose upstream failed: one code decides both the answer's status and the notice's kind, and the save has no other way to be said. A certificate's notes (no chain, expiring soon) are the notice's too, and the Current Certificate card goes on saying the same of the certificate that is served. The enrollment code of a new kiosk stays a card: it has to be read for ten minutes, and a notice goes after fifteen seconds.
- **The TLS Certificate page is worded as a PKI tool is.** The owner's list of replacements: the page had the voice of these documents (Issued to, Chain sent with it, Check and use, Make it and use it, Drop the request), where whoever handles certificates reads Subject, Certificate Chain, Validate and install, Generate and install, Discard CSR everywhere else. The long explanations of how the files are read and where the key stays went with them: the page says what to select and what happens. The public key and the signature algorithm are two rows, since they are two facts. The validity row names the last day and the days remaining, and the first day only for a certificate whose time has yet to come, which is the one case in which it matters. The Copy button of the CSR says Copy CSR, so a Copy button goes back to whatever words it had. It stands in a row with Download CSR and Discard CSR and is a button of their size there (the owner: too small, not the main style); a Copy button is small only beside the value it copies. Generate and install is the colored button of its card, as Validate and install is of its own, since it changes what the web server serves. The notice that backups are off says disabled and stored, by the same list.
- **The update schedule's random delay is one of five values.** The owner's word: let the Administrator choose it, beside the time of day. It is a list like every other choice root's run is asked for (none, 15 or 30 minutes, 1 or 2 hours), so root never reads a number somebody typed. Root's run hands the minutes to the update script as its second argument, since the script reads no file of the service's. A request written before there was a choice names no delay and reads as 30 minutes, which is what every scheduled run had, and a script started without the argument waits up to 30 minutes for the same reason. None is a choice for one installation that should update at a known minute.
- **Restore and Reset are filled red buttons.** The owner's word: solid, and always red. They were outlined in red like Remove in a table's row, which made the two actions that replace the whole database the quietest buttons of their cards. The red is the theme's own danger color, so it follows the palette: the deep red of a light palette with white on it, the lighter red of a dark palette with near black on it, the words chosen by contrast as they are on the accent. Under the pointer the fill moves toward the ink, as the accent does. Remove, Revoke and the question's own button stay outlined: they are one of many in a list, or already asked about.
- **The update output is dark in a dark palette too.** The box was the palette turned around, the ink as its ground, which is a terminal in a light palette and a white sheet in a dark one (the owner: awkward). The theme names the box's two colors now: in a dark palette the ground is the page's, darker than the card around it, with the ink on it.
- **Last Backup names the file by its place at the destination.** The owner's word: the full path, not only the name. The place is recorded with the result when the backup runs, so a destination changed afterwards does not move the last backup on the page. Each destination is written as someone who goes looking for the file would type it: the path in the container, the form `scp` takes over SSH (the account's own folder where the settings name none), and over SMB the share's path with backslashes, as Windows writes it, since a share is most often opened from there. A failed backup names the place the file was to reach, beside the reason it did not.
- **The changelog link leads to the changelog file at the release's tag.** The owner's word: a link to the changelog on GitHub in the Last Update list, expected to be the release's page. A release here is a tag and nothing more, so GitHub's page for it holds the tag's name and no notes; the changelog itself is in the repository, and at the release's tag that release is the first it names. Root's run says which repository the update run follows, as its web address and only where it is one on GitHub, so a kiosk that follows the lab's builder or another host shows no link instead of one that leads nowhere, and a credential in the address never reaches the service. A fork on GitHub links to its own changelog.
- **Sign-out leads to the sign-in page.** A page of its own that said Signed out stood, where the script shows an answer in place, under the address of the page that was left.
- **The script keeps to its budget of lines.** Showing an answer in place took nothing but what was freed: the question before a button is asked at the click, which ended a second pass through the submit, and one list of the forms that were typed into serves the guard and the renewal alike.
- **A live element is the page asked for again,** and no route serves a part of a page: there is one way a page is made and one test of what it holds. The price is a whole page each second while an update runs: one Administrator, a few minutes, compressed.
- **A page that watches keeps no session alive.** A session renews with every request, so a page that renews its own numbers would keep a screen nobody is at signed in for its eight hours.

- **An Administrator's own row on the Users page works like any other.** The page sets the password and clears the second factor of the account that is signed in as well. A sole Administrator who lost the phone with the second factor has a session and no code: that row is the way on without root in the container, and whoever holds an Administrator's session can do the same to every other account anyway.

### Settings and the look

- **Whoever needs a setting asks for it.** The settings of a moment sit behind one atomic pointer, and a reader takes them as it needs them. The sign-in sources and the backups, which import nothing of the settings, are given a function to ask with. A notifier that pushed two values into them was a second way to learn of a change, with one subscriber.
- **One rule for a line of typed text.** A guest's fields, a tablet's label, a site's and the organization's name, the welcome line and an account's display name are trimmed, their inner space made one, and held to valid text of printable characters by the same function. The rule stood five times, and three of the copies took a control character into text that the tablet and the staff pages show. `settings` imports `visit` for it, the package it already reached through `store`.
- **Nothing is required to start.** A service cannot refuse to start for want of settings that are set on its own pages. The settings file remains as provisioning's seed, read once: the database remembers which of its three values were ever set, since a file read at every start brought back a retention period an Administrator had cleared, and the purge ran within the minute.
- **A reset keeps the sites, the settings and the look.** How the installation is set up is not test data.
- **The mode is a choice of its own.** Light, dark or follow the device is saved by its own button, at once, and a look, ready-made or custom, is taken in the mode that is set. A look that brought its mode changed how every tablet reads when only its colors were wanted. A new installation is light on every device, so that it looks the same on each until someone chooses otherwise. The two are still stored as the one text they always were, the mode first: an upgrade reads its own mode again, and nothing is migrated.
- **Quiet text and a field's edge are mixed to a contrast.** A fixed share of ink gave quiet text 4.1 on a field of the first theme and the tablet's fields an edge of 2.2, and gave other palettes other numbers. The server now takes as much of the surface as still leaves 4.5, and as much ink as an edge needs for 3, and a test holds every ready-made theme to both and the words of a refusal to 4.5. The tablet's edge was mixed in its stylesheet, the one color the server did not make.
- **A list that opens is drawn by the stylesheet,** arrow included. Left to the browser, WebKit drew its own box beside fields the theme had drawn.
- **The binary carries the icons' one sprite and not their list.** The list describes the library and only its test reads it. A second test asks the library for every icon a template names, since a name it lacks stops that page for whoever opens it first.
- **The theme is data, never a rule.** A color is seven characters that parse as hex, and every other choice is one of a fixed few words, so the Appearance page is no way to write CSS into every page.
- **Fixed paths.** The socket and the data directory are not settings: nothing ever sets them to anything else.
- **The setup checklist can be dismissed.** An installation may leave a step out on purpose: no backups in a trial, no retention period where the record is kept for good. Any Administrator dismisses it, for every Administrator and for good. The notices of backups that are off and of the two undecided settings stay on the pages whatever the checklist shows.
- **The staff pages are one table,** `pages` in `internal/admin`: a new page is a row, a template and its routes. What a page says about a change, the problem or that it was made, is one embedded type. The helpers that show a page again stay each page's own: each builds its page from different things, and one generic helper would only move that difference into its arguments.

- **One vendor prefix.** The pages are written without them, and a test holds both stylesheets to it. The tablet's `-webkit-tap-highlight-color` is the exception: a tablet's browser flashes every tap without it, and no standard property takes the flash away. The staff pages had two, a font name that `system-ui` covers and a text-size rule for a phone turned on its side, and lost both.

### The container and root's run

- **The fixed paths have no package of their own.** `internal/system` and `internal/apply` name the socket, the data directory and the folder of root's answers for root's run, and the service takes them from there. A package that spelled them a second time could only drift from the first. The update run's outcome has one reader for the same reason: the desk, which the scheduler asks for the alerts and the Updates page for the notes.
- **Root's run is this binary, as `visitor system`.** A shell script with `case` patterns and `openssl` was the alternative: the checks in Go are the ones the page ran, and the unit tests cover them.
- **No free text reaches the web server.** "An Administrator can change anything" and "safely" pull apart exactly at a box that takes configuration text, so there is none. Caddy's admin endpoint stays off for the same reason.
- **Root reads what the service hands over as PEM alone, without waiting, and gives up in the end.** A PKCS #12 file names its own count of rounds, and a pipe never ends: either would let a taken-over service hold the update lock for good. A run gets four minutes and a failed change one more to put back what there was. The process ends itself half a minute past the latest moment that can take, so the limit never falls on a run that is putting things back.
- **Root's run watches its minute,** so that Update now does not wait for the next one. A daemon of root's own was the alternative: this keeps cron the only thing that starts root's code, and a run that dies is replaced within the minute. A lock keeps it to one watcher. What cron starts returns at once and leaves the watching to a process of its own: BusyBox's cron starts no job whose last start it has not seen end, and it saw a start that stayed for 57 seconds end too late, so that the run began every other minute.
- **Caddy holds a request through a restart of the service** (`lb_try_duration 15s`). Without it every request during a release's restart is a 502, the Updates page's own among them. It is no retry of a request that reached the service.
- **Every name is answered until an Administrator says otherwise,** and a restriction is taken only from a browser that came in under one of the names, so it cannot shut out whoever sets it.
- **The service is started through `su`, with a root logger at the other end of a pipe.** `supervise-daemon` opens a service's log after it has changed user, and the service must not be able to alter its log.
- **The supervisor never gives up,** and a restore or a reset ends the service with exit code 0 on purpose: the supervisor starts it again with the new database.
- **No time-sync service and no SSH server.** A container shares its host's clock, and an operator enters it from the host.

### Updates and releases

- **The Go version and the processor's level are part of a release's name.** A rebuild after a Go update, or on another processor, is then a release like any other, with the one before it kept.
- **A release is built for the level of its own processor,** by the owner's rule that whatever is compiled is compiled for the hardware it runs on. No gain was measured: on a processor of level v4, no handler is faster at v3 or v4 than at v1 by more than two runs differ, because the time is SQLite's and the template engine's and the compiler uses little of the newer instructions. The price is that a release starts on no lesser processor: a container moved to one is down until root's daily job has built the release again, a day at most.
- **Only a release that was switched in and did not answer healthy is recorded as failed,** and it is never tried again. It would otherwise be built, switched in and rolled back on every run.
- **The health check asks Caddy on the loopback address and does not verify the certificate.** The request never leaves the container, and the certificate has a check of its own. It asks under the name the web server is held to, and under `localhost` where the web server answers every name: the rule of root's minute run, which writes the name down. The update run used to read the settings file for a name, a file that only seeds a new installation and may name an address that was changed since.
- **The update script stays among root's daily jobs.** Root's minute run keeps the schedule, and it is the release's own binary: a release that does not start on this processor takes it along. The daily start needs no binary and looks for that one case alone.
- **The release script is the gate, and there is no Git hook:** the workstation has no Go. The tag means "this commit passed", which is what a signature would stand in for.
- **2 cores and 1 GB.** The build compiles the SQLite module and peaks near 850 MB, most of it file cache. The service itself holds about 20 MB.
- **The update run's output is a file the service reads,** and the Updates page shows it by asking for itself again: no socket, no stream, and no route for the output alone. The file holds one run. With the ends of earlier runs kept above it the output was too long to read, and the log in `/var/log` keeps every run.
- **A look is the update run with nothing acted on,** not a second program or a second path: what `--check` names is what Update now builds, and a run that finds nothing newer costs what a look costs. The script asks which of the two it is only where it would act (the minute run's line in root's crontab, the upgrade, the build, the status file), so a look can neither raise nor clear an alert.
- **Whether an upgrade replaced Caddy is told by its program file's inode, size and time,** not by a checksum: reading its 60 MB twice was the larger part of a run with nothing to do.

### Backups

- **The database a restore or a reset replaces is kept as the closed file itself.** A copy made through SQLite needs every page to read, and a restore is the remedy for a database that does not read to its end. The copy before a migration stays a snapshot, because the database is open then. A start that is told to stop while it applies one leaves what is staged for the next start: it was cut short, not refused.
- **A restore keeps this installation's tablets.** A tablet's enrollment is a fact about the lobby of today, not about the day the snapshot was taken, and a restore must not be a way to bring a revoked tablet back. A reset still ends every enrollment.

### The dependency budget

Six direct modules, each weighed against writing the thing by hand:

- `modernc.org/sqlite`: SQLite without cgo, so the binary stays static. It is large, and `vendor/` with it.
- `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`: token validation is not to be hand-rolled.
- `github.com/go-ldap/ldap/v3`: writing LDAP's wire format by hand is the worse risk.
- `rsc.io/qr`: draws the second factor's key, and depends on nothing.
- `software.sslmate.com/src/go-pkcs12`: the standard library reads no PKCS #12, and Go's frozen `x/crypto/pkcs12` reads only the old ciphers, where Windows and OpenSSL write AES.

The backup's SSH and SMB transports are the system's own programs: written in Go they would cost two more modules.

### The lab

- **One MAC address per VMID.** A container made again takes the lease of the one before it. With random addresses every run took new leases until the DHCP pool was empty.

### The documents

- **The guide holds what the code cannot say for itself.** The purpose, the boundaries, the choices and what has to stay true are in the guide. What the code states and a test holds is not said there a second time: the schema is `migrations/`, the staff routes are one table that the role test walks, the direction of the imports is `cmd/visitor/rules_test.go`, and the steps of the update run are its script. The guide is read before every change, so its length is paid each time, and a second statement is one more thing to keep true by hand.
- **The guide names what must stay proven, not each case of it.** It lists the kinds of proof that may never go: every route as every role, the serializer's vectors, each refused restore, the upgrade and the way back, the purge in the file's bytes, the budgets, both scripts in a browser, the deployment end to end. The cases of each are the tests themselves, named for what they prove. Removing one of those kinds takes an entry here; a case more or less inside one does not.

## Left out

Version 1's scope is in the design's "Scope and principles", and signed releases and a CI system are among the trade-offs above. Also left out:

- **Certificates from ACME.** The kiosk lives on an internal network with an internal authority. The signing request the page makes is the internal equivalent.
- **HSTS, the other security headers and an access log as choices.** The headers are the service's and tested with it, and an access log would hold search addresses with visitors' names in them.
- **A choice among TLS 1.3's cipher suites, or of the order of key exchange groups.** Go offers none of the first, and the second has one right answer.
- **The container's clock from the staff pages.** Provisioning sets it from the settings file's first site.
- **A live preview of a palette.** The look is mixed from three colors on the server, and a preview would be a second mixer, in script.
- **A search that filters as it is typed.** It is a request per key for what Enter does.
- **WebP and AVIF, a logo on the staff pages, cropping or dimming a background, the media files in a backup.**
- **Microsoft Graph for the suggested names.** It needs an application permission in the tenant and one more egress rule.
- **A check of the count of rounds in an Administrator's own PKCS #12 upload.** Only an Administrator can upload one, and root never reads such a file.

## What the lab cannot show

- **A person on the real tablet.** The 60 seconds are a guest's, with the production NDA text on the device the lobby will have.
- **GitHub itself.** The lab's repository stands in for it, over SSH with a key and over HTTP without one. The first kiosk set up from GitHub is the proof of that fetch.
- **Entra ID itself.** The stand-in speaks the same protocol and gets every check wrong in turn in the tests.
- **Active Directory itself.** What only a domain controller shows: the rule for nested membership (`1.2.840.113556.1.4.1941`), the bit test on `userAccountControl`, the limit of 1,000 entries a search, and the controller's certificate against the pasted authority.
- **A list of a thousand names on the tablet's own browser,** and a background video on it.
- **Not held by a test:** the update run's wait for its lock, Caddy's start after its package changed, the service's stop and the log's rotation, which are read from the scripts; four small behaviours of the tablet's script that the browser test passes over; and of the staff pages' script, Copy against a real clipboard and the browser's own question when a changed form is left, which it shows only to a person.

## Before production

The code waits for none of these. Each is the organization's to settle.

| Item | Why it matters |
| --- | --- |
| GitHub rules | `main` rejects force pushes and deletion, and `v*` tags cannot be moved or deleted. Multi-factor sign-in on the account. |
| NDA wording and acceptance | Whether a tap on I agree beside the guest's displayed name, recorded with time, version and hash, meets counsel's bar, and whether the guest is to get a copy. |
| The US person question | Its exact wording, and what a host does when the answer is no. The wording in the page is a placeholder. |
| Retention period | It has no default, and nothing is purged while it is not set, which is the safe side of an undecided question. Its basis has to count the snapshots and the backup destination. |
| Tablet management | A dedicated kiosk device, or a standalone kiosk browser, that keeps cookies across a restart. |
| Tablet network | The tablet reaches the kiosk on TCP 443 and its own update services, and nothing else internal. |
| Certificate | Its lifetime and template at the organization's authority. |
| `latest-stable` | Whether unattended moves to a new Alpine release meet the organization's change control. |
| Backup destination | A place inside the organization's boundary, an account that can write only one folder there, and the firewall rule to it. |
| Sign-in sources | For Entra ID the app registration with its two app roles. For Active Directory a read-only account, the two groups, a group per site, the authority certificate and the firewall rule. The first sign-in against the real one is the test of it. |
