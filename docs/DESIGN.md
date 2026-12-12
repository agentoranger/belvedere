# Visitor check-in kiosk: mission and design guide

## Mission statement

Every guest who walks through the door is welcomed in under a minute, shown plainly what we ask them to keep confidential, and can trust that their information is handled with care.

The organization gets a tamper-evident record of who visited, when, who hosted them, and exactly what they agreed to.

The system that does this is small enough for one person to understand completely, and it keeps itself current and secure without hands-on maintenance.

## How to use this guide

This guide states the whole current design as one clean statement: a change is written in where it belongs, as if it had always been there. Requirements marked **must** are binding. Where it says **verify**, confirm the mechanism against current upstream documentation or source before relying on it. If a requirement conflicts with what upstream supports, stop and raise it instead of working around it.

`docs/DECISIONS.md` holds the reasons: what was chosen over what, the trade-offs accepted, what was left out, and what is to settle before production. A **must** is never weakened without an entry there. `README.md` has the setup, `deploy/README.md` is the operator's reference, and `CLAUDE.md` repeats the rules that apply to every change.

## Scope and principles

Version 1 covers check-in, NDA acceptance, check-out, expected guests, and staff pages for lookup, export, backups and administration, across an organization's sites from one instance. Staff are Administrators, who reach everything, or Hosts, who reach the visits of the sites assigned to them. They sign in through Entra ID, through Active Directory, or with a local account.

Out of scope for version 1: offline queuing, badge printing, photo capture, invitations sent to a guest, SAML, and any native Android code.

Phase 2, outlined at the end of this guide and built after version 1 is accepted: host notification through Teams with an email fallback, and email delivery of IT alerts. Version 1 sends no email and no Teams messages.

Principles, in priority order when they conflict:

1. **Integrity of the record.** A visit record is never silently altered or lost.
2. **Security by subtraction.** Every dependency, port, feature, and stored field has to justify itself. The default answer is to leave it out.
3. **Hands-off updates.** The container keeps itself current, unattended, with automatic rollback. Shipping a release takes one command.
4. **Respect for the guest.** The flow is fast, the wording is plain and warm, and the kiosk collects only what the organization needs.
5. **Boring technology.** Standard library first. No frameworks, no build chain for the frontend, no plugins.

Simplicity is how these are kept (**must**): one mechanism per job, and the smallest one that does it. Before adding a table, a route, a setting, a script or a background job, look for a way to meet the requirement with what already exists.

Dependency budget (**must**): the Go service uses the standard library plus exactly six direct third-party modules:

- `modernc.org/sqlite`, pure-Go SQLite;
- `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`;
- `github.com/go-ldap/ldap/v3`;
- `rsc.io/qr`, which draws the second factor's key as a QR code and depends on nothing;
- `software.sslmate.com/src/go-pkcs12`, which reads a certificate that comes as a PFX.

Their transitive dependencies arrive through vendoring. Tools pinned in `go.mod` do not count. The frontend has zero third-party code. Adding a dependency takes an entry in `docs/DECISIONS.md` first.

## Baseline

The container follows Alpine's `latest-stable` and takes Go, Caddy and git from its packages, so new Alpine, Go and Caddy releases arrive without intervention. `go.mod` declares `go 1.27`, the oldest Go the code needs. Rules that follow (**must**):

- The binary embeds the time zone database with `import _ "time/tzdata"`: Alpine installs none by default, and a site's midnight needs its zone.
- `modernc.org/sqlite` requires the exact `modernc.org/libc` version pinned in its own `go.mod`. Never update `libc` on its own. Dependabot is told to leave `libc` alone.
- `staticcheck` and `govulncheck` are pinned as `tool` dependencies in `go.mod`, vendored with the rest, and run with `go tool`, so every run uses the same versions.
- The race detector needs glibc, so the tests run in a Debian container of the lab and never on Alpine.

## Architecture

A tablet in kiosk mode loads a web app from one unprivileged Alpine LXC container. Caddy terminates TLS and proxies to a single Go binary that owns all logic and a SQLite database. Nothing is stored on the tablet. The sites share the one instance over the network between them; each tablet is enrolled to a site, and every record carries that site code.

| Component | Choice | Notes |
| --- | --- | --- |
| Tablet | Android, locked to one URL in a kiosk browser | Managed and updated by MDM, in a maintenance window. No app code on the device. |
| Container | Unprivileged Alpine LXC on a Proxmox host, on a server network | A host name of its own, such as `visitor.example.com`. 2 vCPU, 1 GB RAM, 4 GB disk. The build that runs inside it sets the size: the service itself holds about 20 MB. |
| TLS and proxy | Caddy from the Alpine package repository | Stock build only, no plugins, so `apk` can update it. Listens on 443, redirects 80. Its defaults, each of which an Administrator may change on the Web server page, are in "Configuration". |
| Service | One static Go binary, `CGO_ENABLED=0`, assets embedded with `embed` | Runs as a dedicated non-root user under OpenRC's `supervise-daemon`. Listens on a Unix socket that only Caddy can reach. |
| Database | SQLite, WAL mode, `STRICT` tables | One file in `/var/lib/visitor/`. |
| Kiosk frontend | Hand-written HTML, CSS, and JavaScript | Server-rendered with `html/template`. No framework, no bundler, no CDN, no web fonts. |
| Staff frontend | Same binary, separate route tree `/admin` | Two roles and three sign-in sources ("Staff access"). |

### Service rules (**must**)

- Route with the standard `net/http` `ServeMux` method and path patterns. Log with `log/slog` in JSON to stdout.
- Use the newest standard library API that Go 1.27 offers in place of hand-rolled or third-party code: `http.CrossOriginProtection`, `os.Root`, `crypto/rand.Text` for tokens, `signal.NotifyContext`, `sync.WaitGroup.Go`, `slices` and `maps`, and `testing/synctest` for anything time-dependent.
- Pass `context.Context` as the first argument through every request path and every database call.
- Open the database twice through `database/sql`: one handle capped at a single connection for writes, whose transactions begin immediate, and one read-only pool.
- SQLite runs with `journal_mode=WAL`, `foreign_keys=ON`, `secure_delete=ON` and the kiosk's own `application_id`, none of which is a choice. `synchronous` is FULL, since durability wins over write speed at this volume, the page cache and the checkpoint size are SQLite's own, and the wait for a lock, `busy_timeout`, is 5 seconds. Those four an Administrator may set on the Database page, three from a fixed few values, `synchronous=OFF` not among them, and the wait as 1 to 60 seconds, and they hold from the next start.
- One in-process scheduler runs all periodic work: the midnight auto-close, the retention purge, session expiry, the daily chain head log line, the backup when an admin has scheduled one, the removal of expired safety copies and of expected guests whose day has passed, the daily read of the directory groups, the check whether an Administrator has the password it was given, and the read of the last update run's outcome. Every job is written as "bring the state up to now", is safe to run twice, and runs once at startup, so a job missed while the service was down is caught up with no extra code.
- Security headers are set in one Go middleware, not in Caddy, so they are tested with the handlers.
- Set `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, and `MaxHeaderBytes` on the server. Wrap every request body in `http.MaxBytesReader`.
- Shut down gracefully on SIGTERM: stop accepting, drain in-flight requests, checkpoint the WAL, close the database.
- Startup is the only code that opens the database. It applies any pending restore or reset, then migrations, then verifies the chain, and only then serves.
- What an Administrator sets in the database is read through one package, `internal/settings`. A change holds from the next request on, with no restart. Nothing of it is required to start: an installation with nothing set serves its staff pages and says on them what is undecided. "Configuration" says where every setting is kept and what stays root's to write.
- `/healthz` is the one status route. It answers 200 while the process is up and the database is writable, and 503 otherwise. Its JSON body carries `status` (`ok` or `degraded`), `version` (the build's tag and commit), `nda` (the id of the current NDA text), `look` (the name of the stylesheets, which changes with the build and with everything the Appearance page and the organization's name put on a page: the theme, the welcome line, the logos and the background), and `alerts`, a list of fixed codes: `chain_broken`, `update_failed`, `certificate_expiring`, `backup_failed`, `default_password`, `directory_failed`. It returns no visitor data.

### Frontend rules (**must**)

The only browsers that matter are current Chrome on the managed tablet and a current desktop browser for admins. Write for those and nothing older.

- Plain ES modules, modern CSS (custom properties, nesting, logical properties, `dvh` units), and the system font stack. No transpiling, no polyfills, and no vendor prefixes but one: the tablet's `-webkit-tap-highlight-color`, which no standard property replaces. No inline script or style.
- Screen changes use the View Transitions API and respect `prefers-reduced-motion`. Hidden screens are marked `inert`.
- Network calls use `fetch` with `AbortSignal.timeout`.
- Inputs set `inputmode`, `autocapitalize`, and `enterkeyhint` so the on-screen keyboard fits each field, and `autocomplete="off"`. No visitor data is written to browser storage.
- Touch targets are at least 48 px, contrast meets WCAG AA, and layout works in both orientations.
- Kiosk JavaScript is one module of 400 lines at most, and the staff pages' is one of 150. A test holds each to its number. If one grows past it, the design is wrong.
- Staff pages are server-rendered forms and tables, and every one is whole with JavaScript turned off. One module, `web/static/admin.js`, shows the answer to a post where the page stands, and adds what a form and a link cannot do, each asked for by an attribute on the element it serves:
  - `data-live`: an element that renews itself every so many seconds, and with `data-tail` one whose text only grows, which is the update console;
  - `data-confirm`: a question before a button that cannot be taken back, asked in the layout's one `dialog`;
  - `data-copy`: a button that copies a value;
  - `data-guard`: a form that asks before its changes are left behind;
  - `data-now`: a form that is sent as soon as a field of it changes, which is the custom theme. Its button is shown only where no script runs.
- The server knows one kind of answer: every change is a form's post, answered by a whole page, and no route serves a part of a page. The module sends a post as the form itself would and makes the page that asked into the page that answers. What is the same is not touched, so the page keeps its place, a button the cursor and another form what was typed into it; a new look's stylesheet is added before the old one goes; an answer from another address is shown under that address. A form that was typed into and comes back different is replaced whole. A post that would leave the typed changes of a guarded form behind is left to the browser, which asks, and so is a search or a link, which is an address of its own. When no answer comes, the page is loaded again and says what holds.
- What a page says of the last thing done has its place on the page whether it says anything or not, so that a page is built the same before and after. On a signed-in page that place lies over the top corner of the window and outside the page's flow: it is in sight wherever the page is read, and nothing moves when it appears.
- A live element is the page itself, asked for again at its own address. Once nothing on a page is live, the whole page is renewed, so that everything around the live elements is what the server has. A page of another release is loaded by the browser, with that release's script. A browser without script gets the Updates page again every other second while a run goes, by a `meta` in a `noscript`, and loads the other pages again by hand.
- The stylesheets name no color of their own. Every color, corner and shadow is a custom property of the theme, which the server writes in front of the stylesheet it serves. A theme is a palette of ink, accent and surface for light and one for dark, the corners, and how the icons are drawn. Which of the two palettes a page uses is the mode: light, dark, or follow the device. The mode is no part of a theme and is saved by its own button, so a theme, ready-made or custom, leaves it as it is set. A new installation has the first ready-made theme, light on every device. The two are stored as one text. Everything else is mixed from the three colors on the server. A palette whose ink has a contrast under 4.5 on its surface, or whose accent has one under 3, is refused.
- Icons come from one library, `web/icons/desk.svg`, and are written into the page as inline SVG by the template function `icon`, drawn in the theme through the library's three custom properties. An icon says nothing to a screen reader: the words beside it do. `docs/icons/` holds the library's own description and its studio.

## Guest flow

The kiosk page is one HTML document holding all six screens. A typed check-in passes four of them with no network request between them, and the whole visit is sent in one request at the end; I am expected and Check out each ask the service for their list. Check-in should take under 60 seconds, not counting time spent reading the NDA.

1. **Welcome.** Two choices: Check in, Check out. Above them the organization's logo where an Administrator uploaded one, else the words of welcome, and under that a welcome message where one is set; without one there is no line and no room for one. Behind every screen lies the background an Administrator chose: none, which leaves the look's own page, or a solid color, a picture or a silent video that plays in a loop on every device. On a color, a picture or a video each screen is a card.
2. **About you.** Full name, company, email (optional), who you are visiting, purpose of visit, and US person status (yes or no). Names are suggested for who you are visiting, and a guest who is expected taps I am expected in place of typing.
3. **Agreement.** The current NDA text. The guest's name and company are shown beneath it with one large I agree button, which enables once the end of the text has been on screen (at once, when the text fits without scrolling). No typing and no signature.
4. **Done.** A thank-you screen that names the host and resets to Welcome after 10 seconds.

Kiosk behavior (**must**):

- **Idle reset.** Any screen with entered data resets to Welcome after 60 seconds without a touch or a scroll, so the next guest never sees the previous guest's details. The Agreement screen allows 5 minutes, because a guest who reads carefully touches nothing.
- **Staying current.** The page polls `/healthz`. While idle on Welcome, it reloads itself when the build version, the look or the NDA id differs from what it shows, and when it is an hour old, so the suggested names are never much older than the day's read of the directory. While a guest is partway through, a new NDA text is brought into the page in place, from the page's own route, so that the guest reads the current text and keeps what they typed; a guest at the agreement is told that it was updated and reads it to its end again. Either way a new NDA text shows within half a minute.
- **Suggested names.** The names suggested for who you are visiting are part of the page, a `datalist` the browser filters with no script and no request: the people of the directory group an Administrator chose for the kiosk's site, and the Hosts assigned to it, by display name and nothing else, 1,000 at most. What the guest sends is the text of the field, whether picked or typed, and the record keeps it as text.
- **I am expected** shows today's expected guests of the kiosk's site as the check-out list shows open visits: first name and last initial. Tapping one asks the server for that guest's name, company, host and purpose and fills the form. The guest still answers the US person question, reads the agreement and agrees. Anyone in the lobby can tap a name and see those four fields.
- **The attention page.** Until an NDA text is published, and on a device that is not enrolled, `GET /` shows a neutral "this kiosk needs attention" page. On an unknown device that page holds the field for the one-time enrollment code.
- **Wording.** Guest-facing wording is warm, direct, and free of legal throat-clearing outside the NDA itself.

### Check in

The kiosk generates the visit id with `crypto.randomUUID()` and sends the visit as `PUT /api/visits/{id}`. The id is the visit's key in the database, so the request is idempotent by construction: a retry after a dropped connection finds the visit already stored, gets the same answer, and never changes what the first request stored. The answer holds only what the request itself sent, so an id that is another visit's tells its sender nothing of that visit. There is no idempotency header, column or lookup.

The request names the NDA version the guest was shown. The server refuses one that is not current, and the kiosk brings in the new text, so nobody agrees to a text that has been replaced.

Tapping I agree is the acceptance. The check-in event records the NDA version, the server timestamp, the site, the kiosk, and a digest of the visit's details, which commits the record to the guest's name and company exactly as the Agreement screen displayed them. The admin's record view states it in plain words, for example "Jane Doe of Acme agreed to NDA version 3 at NYC".

### Check out

Check out is two taps and under five seconds: tap Check out, tap your name.

- The list shows today's open visits for this site as large buttons, most recent first, labeled with first name and last initial. When two share a label, both also show their check-in time. With more than 12, a search box filters the list as the guest types.
- The list never shows a company, a host or a full last name. Anyone in the lobby can walk up to it and check out a visit that is open today.
- Tapping a name checks out immediately, with no confirmation.
- The Done screen says goodbye by first name and offers Undo for 5 seconds. Undo appends a `check_out_undone` event, and the server accepts it only from the same kiosk within 15 seconds of the check-out.
- A Host or an Administrator can close an open visit from the staff pages, for a guest who left without the tablet. That appends a `staff_check_out` event, and the log names who did it.
- Any visit still open at midnight in the site's time zone is closed by the service with an `auto_close` event, and so is a visit still open at a site when the site is removed. Reports and exports show these as closed by the system, and a staff check-out as closed by staff, never as a guest check-out.

### Expected guests

A Host enters a guest ahead of the visit: site, day, name, company, host and purpose. Nothing is sent to the guest, so no email address is asked for. On that day the guest finds their name on the tablet, and the check-in that follows is a check-in like any other, with the same record.

- An expected guest is not part of the record and is not in the chain. It is a form filled in early, and until it is used it can be removed and entered anew.
- The check-in names the expected guest it came from, and the server removes that row in the transaction that stores the visit. A row that was not used is removed after its day's midnight at its site.

## The record

The record is an append-only event log. Nothing is updated in place.

| Table | Purpose | Key fields |
| --- | --- | --- |
| `nda_version` | Every NDA text ever published | id, full text, SHA-256 of text, published\_at, published\_by |
| `kiosk` | Enrolled tablets | id, site code, label, token hash, enrolled\_at, revoked\_at |
| `visitor_detail` | Personal data for one visit | visit id, salt, name, company, email, host, purpose, US person flag |
| `event` | Append-only log | sequence, visit id, type, site code, kiosk id, server UTC time, nda\_version id, detail digest, replaced head, prev\_hash, row\_hash |
| `user` | Everyone who may sign in | id, source (local, Entra ID or Active Directory), the source's own name for the person, display name, role, disabled; for a local account the password's hash and whether it must be changed; for an account whose password is checked here or in Active Directory, the second factor's key and the time step of its last code |
| `user_site` | The sites of a Host | user id, site code |
| `directory_person` | The names the tablet suggests | site code, display name |
| `expected_guest` | Guests a host entered ahead of their visit | id, site code, day, name, company, host, purpose, entered by, entered at |
| `admin_session` | Signed-in staff. No visit history. | session id hash, user, created, last seen |

Event types: `check_in`, `check_out`, `check_out_undone`, `staff_check_out`, `auto_close`, `purge`, `restore`, `reset`, `publish`.

There is no `visit` table. A visit is its events: it is open when its latest event is `check_in` or `check_out_undone`. A unique index on the visit id of `check_in` events is what makes check-in idempotent.

Integrity rules (**must**):

- `row_hash` is SHA-256 over `prev_hash` plus the canonical serialization of the row.
- `detail digest` is SHA-256 over the canonical `visitor_detail` row, so the chain commits to what the guest entered and agreed to. The row carries a salt of 16 random bytes, made by the server at check-in and removed with the row, so that after a purge the digest left in the chain cannot confirm a guess at who visited.
- Publishing an NDA text stores the `nda_version` row and appends a `publish` event in one transaction. The event names the version and carries the SHA-256 of its text as its digest, so the chain commits to every text a guest agreed to. No text is copied into the chain or into a visit's rows: a check-in names its version by id. A record that holds no `publish` event, which is one made before the chain held the texts or a snapshot of one, gets an event for each of its versions at the next start.
- Database triggers reject `UPDATE` and `DELETE` on `event` and `nda_version`, and `UPDATE` on `visitor_detail`. A detail row is written once and deleted once.
- Retention purge deletes the `visitor_detail` row and appends a `purge` event in one transaction, and then empties the write-ahead log into the database file. The chain stays intact and shows that a record existed and was purged on schedule, and with `secure_delete` no byte of either file holds the row.
- Timestamps are server-side UTC only, displayed in the site's time zone. Client clocks are never trusted.
- **Verify** checks four things: every link of the chain, the digest of every detail row that still exists against its check-in event, that every visit without a detail row has a `purge` event, and the text of every NDA version against its `publish` event. It runs at startup and as an admin action. A failure raises `chain_broken` and never stops the service: the lobby keeps working and new events keep appending.

What the chain proves: a change to any row is detected unless every later hash is recomputed as well, and someone who can write the database file can do that. So the head of the chain (the last sequence number and its `row_hash`) is recorded where the service cannot rewrite it afterwards: the scheduler writes it to the log once a day, the Verify page shows it, and every printed visit record carries its own row hashes. A rewritten or shortened chain does not contain the heads recorded before it, and Verify takes a recorded head as an optional input and says whether the chain contains it. Once logs are forwarded to the SIEM, the anchor is outside the container with no further work.

### Canonical serialization

Hashes are computed over one exact byte format, so any future implementation can verify old records. The format is the ASCII prefix `v1`, then each field in the column order documented in `internal/visit`, each encoded as its UTF-8 byte length in decimal, a colon, and the bytes. Integers are decimal text, times are RFC 3339 UTC to the second, booleans are `0` or `1`, and raw bytes are lowercase hex. A null field has length `-1` and no bytes. Golden test vectors for this format are committed and never change.

### Visit record

The admin view renders a print-styled HTML page per visit: the exact NDA text for that version, visitor details, the acceptance statement, server timestamp, site, kiosk, and the record hashes. Printing that page to PDF from the browser produces the file copy. Version 1 ships no PDF library.

## Interface specification

These routes, settings, and limits are the contract. Changing one takes an entry in `docs/DECISIONS.md`.

### Routes

| Method and path | Caller | Purpose |
| --- | --- | --- |
| `GET /` | Kiosk | The kiosk page, or the attention page |
| `POST /enroll` | Kiosk | Exchange a one-time code for the kiosk cookie |
| `PUT /api/visits/{id}` | Kiosk | Check in |
| `GET /api/visits/open` | Kiosk | Today's open visits for this site: id, first name, last initial, check-in time |
| `POST /api/visits/{id}/checkout` | Kiosk | Check out |
| `POST /api/visits/{id}/checkout/undo` | Kiosk | Undo a check-out |
| `GET /api/expected`, `GET /api/expected/{id}` | Kiosk | Today's expected guests for this site: id, first name, last initial. One of them: name, company, host, purpose |
| `GET /static/{version}/{file}` | Any | Embedded assets, cached as immutable |
| `GET /look/{look}/{file}` | Any | The staff pages' or the tablet's stylesheet with the theme's rules in front of it, cached as immutable under the name of the look |
| `GET /media/{file}` | Any | An uploaded logo or background under the name of its content, cached as immutable, with a policy of its own that lets an SVG load and run nothing |
| `GET /healthz` | Any | Status, build version, NDA id, alerts |
| `GET /admin/login`, `POST /admin/login`, `POST /admin/logout` | Any | The sign-in page, sign-in with a name and a password, and sign-out |
| `GET /admin/login/oidc`, `GET /admin/callback` | Any | Sign-in through Entra ID |
| `GET /admin/account`, `POST /admin/account` | Staff | One's own account: a local account's password, and the second factor of an account that signs in with a password |
| `GET /admin/` | Staff | Home: today at the user's sites, the latest visits, and for an Administrator the setup checklist: the steps a new installation still needs, each with its page, until all are complete or an Administrator dismisses it |
| `POST /admin/setup/dismiss` | Admin | Takes the setup checklist off the home page for good |
| `GET /admin/visits`, `GET /admin/visits/{id}` | Staff | Search, and the visit record view |
| `POST /admin/visits/{id}/checkout` | Staff | Close an open visit for a guest who left without the tablet |
| `GET /admin/export.csv` | Staff | Date-range export |
| `GET /admin/expected`, `POST /admin/expected`, `POST /admin/expected/{id}/remove` | Staff | Expected guests: list, enter, remove |
| `GET /admin/nda`, `POST /admin/nda` | Admin | View and publish NDA text |
| `GET /admin/kiosks`, `POST /admin/kiosks`, `POST /admin/kiosks/{id}/revoke` | Admin | Enroll and revoke tablets |
| `GET /admin/verify`, `POST /admin/verify` | Admin | The chain head, and Verify |
| `GET /admin/backup`, `POST /admin/backup`, `POST /admin/backup/run` | Admin | The backup schedule and destination, and Back up now |
| `GET /admin/backup/download` | Admin | A fresh snapshot of the database, as a file |
| `POST /admin/backup/restore`, `POST /admin/backup/reset` | Admin | Replace the database with an uploaded snapshot, or with an empty one |
| `GET /admin/users`, `POST /admin/users`, `POST /admin/users/{id}` | Admin | Everyone who may sign in. The first post creates a local account, or saves the whole table at once: every local account's role and every Host's sites. The second acts on one account: a new password, its second factor cleared, disable, enable. An Administrator's own row is a row like any other: the password and the second factor of one's own account can be set and cleared there too |
| `GET /admin/sources`, `POST /admin/sources` | Admin | The sign-in sources: Entra ID, Active Directory, and the directory group whose people each site's tablet suggests |
| `GET /admin/sites`, `POST /admin/sites`, `POST /admin/sites/{code}/remove` | Admin | The sites: add one, name it and set its time zone, remove one that no tablet is registered at |
| `GET /admin/settings`, `POST /admin/settings` | Admin | The organization's name, the public address, the retention period |
| `GET /admin/appearance`, `POST /admin/appearance` | Admin | The look: a mode, a ready-made look, or two palettes and the style, each saved by itself; and what the tablet's first page shows |
| `POST /admin/appearance/welcome` | Admin | Set the welcome message, or with an empty one unset it |
| `POST /admin/appearance/background` | Admin | The background's one form: choose what lies behind the tablet's screens, nothing, a solid color, or the uploaded picture or video, and with a file in it upload that picture or video |
| `POST /admin/appearance/media`, `POST /admin/appearance/media/remove` | Admin | Upload a logo or a logo for a dark page, and remove one |
| `GET /admin/web`, `POST /admin/web` | Admin | The web server: TLS versions, key exchange groups, cipher suites, HTTP/3, compression, and the names it answers |
| `GET /admin/certificate`, `POST /admin/certificate` | Admin | The certificate that is served, and the upload of another as PEM, DER or PKCS #12 |
| `POST /admin/certificate/self` | Admin | Make a self-signed certificate and use it |
| `POST /admin/certificate/request`, `GET /admin/certificate/request.csr`, `POST /admin/certificate/request/remove` | Admin | Make a key and a signing request, download the request, drop it |
| `GET /admin/updates`, `POST /admin/updates`, `POST /admin/updates/run`, `POST /admin/updates/check` | Admin | The running release, the last update run and its output as it is written, its schedule, Update now, and Check for updates, which only looks |
| `GET /admin/database`, `POST /admin/database` | Admin | The database file's facts and its tuning |
| `POST /admin/database/run`, `POST /admin/database/restart` | Admin | Upkeep by hand (check, checkpoint, optimize, compact), and a restart of the service |

Staff is a Host or an Administrator, and a Host is answered only for the sites assigned to them: a visit or an expected guest of another site is not found. Admin is an Administrator alone. Elsewhere in this guide "an admin" is an Administrator.

### Configuration

An Administrator sets these on the staff pages. Each is stored in the database, so a backup holds it and a restore brings it back. A reset keeps all of it.

| Setting | Page | Meaning |
| --- | --- | --- |
| Sites | Sites | Each site's code, which the record names and which never changes; its name; its time zone, which decides when its day begins and ends. The first site's clock is the one the backup schedule runs on. A site goes only when no tablet is registered at it. Its visits stay, and those still open are closed by the service. |
| Organization | Settings | The name on the tablet's Welcome and on the staff pages. |
| Public address | Settings | The HTTPS origin staff and tablets use. Entra ID sends a sign-in back to it, so Sign in with Microsoft is offered only once it is set. |
| Retention period | Settings | Days a visitor's details are kept. It has no default: while it is not set nothing is purged, and every Administrator's page says so. |
| Look | Appearance | The theme of the staff pages and the tablet. |
| Welcome message | Appearance | The line under the logo on the tablet's Welcome, 200 characters at most. Unset, there is none. |
| Background | Appearance | None, a solid color as #RRGGBB, or the uploaded picture or video. An upload chooses itself. |

Five more are an Administrator's and are not in the database, because they are about this container and not about the record, so a restore leaves them as they are:

| Setting | Page | Meaning |
| --- | --- | --- |
| Web server | Web server | TLS 1.3 alone or with TLS 1.2; the key exchange groups; the cipher suites of TLS 1.2; HTTP/3; compression; the names it answers, and whether it answers only those. Every value is one of a fixed list that the page shows whole. The defaults: TLS 1.3 alone; X25519 with ML-KEM-768, X25519, P-256 and P-384; HTTP/3 off; Zstandard and gzip; every name answered. |
| Certificate | Certificate | The certificate the web server serves, with its key and chain. |
| Update schedule | Updates | Whether the update run starts by itself, on which days, and after which hour of the container's clock. The default is every day after 02:00. |
| Database tuning | Database | `synchronous` (FULL, EXTRA or NORMAL), the page cache, the wait for a lock and the checkpoint size, in a file beside the database, read when it is opened. |
| Logo and background | Appearance | A logo and, for a page that is dark, a second one, each a PNG, an SVG or a GIF; a background that is a PNG, JPEG or GIF picture or an MP4 or WebM video. A GIF may be animated. Files in `media/` of the data directory. A backup does not hold them. |

The first three are asked of root's own run through the folder `system/` of the data directory, and hold within a minute or are refused with the reason ("Host and process").

The backup settings and the sign-in sources are an Administrator's too, in files of their own in the data directory, because they hold secrets ("Backups", "Staff access").

What stays root's to write: the web server's configuration, the certificate and its key, the schedule of the update run, and the repository the kiosk follows, with a deploy key where that repository is private. For the first three a page asks and root's own run decides. The repository and its key no page touches.

Provisioning may be given `/etc/visitor/visitor.env`, for an installation that is to be set up before anyone signs in. Without the file, everything is set on the staff pages.

- The file is one `KEY=value` a line, taken as it stands and never run as shell.
- The service reads it once: at a start, each of `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS` is taken for whatever nobody has set yet, and never again once it was set, also when an Administrator emptied it since. A value it cannot take is logged and stops nothing.
- The first site's time zone there becomes the container's clock, and where no certificate is brought the address's host name goes into the one the container makes.

Paths are not settings: the socket is `/run/visitor/visitor.sock` and the data directory is `/var/lib/visitor/`.

### Limits

| Input | Limit |
| --- | --- |
| Request body | 64 KB |
| Sites | 50; a code of 2 to 8 capital letters or digits; a name of 60 characters |
| Organization's name | 60 characters |
| Retention period | 1 to 36,500 days |
| Restore upload | 64 MB, on that one route, which also sets its own read deadline |
| Certificate upload | 1 MB, on that one route; 8 files of 256 KB each; 32 certificates |
| Logo | 1 MB |
| Background | A PNG or JPEG of 8 MB; a GIF or a video of 64 MB, on its route, which also sets its own read deadline; a picture of 8,192 pixels a side |
| Names the web server answers | 16, each a host name or an IPv4 address |
| Visit id | A well-formed version 4 UUID |
| Name, company, host | 1 to 100 characters (company may be empty) |
| Email | Up to 254 characters, optional, syntax checked |
| Purpose | 1 to 200 characters |
| Check-ins | 10 per minute per kiosk |
| Enrollment attempts | 5 per 10 minutes per source address, which is the address Caddy reports |
| One-time enrollment code | 8 characters from `crypto/rand.Text`'s alphabet (40 bits), single use, valid 10 minutes |
| A local account's password | 12 to 128 characters, any characters, no rule about their kind |
| Sign-in attempts | In 10 minutes, 5 per name and 20 per source address |
| A second factor's code | 6 digits, 30 seconds, one step early or late accepted, each code once |
| Names a tablet suggests | 1,000 per site. A directory group with more is not read, and `directory_failed` says so |
| Expected guests | The visit's own limits for name, company, host and purpose; a day from today to 90 days ahead |

## Security requirements

The kiosk is an untrusted device in a public lobby. It can add records and close today's visits, and nothing else. Every requirement below is a **must**.

### Network

- The container accepts inbound TCP 443 and TCP 80 only, with UDP 443 where an Administrator turned HTTP/3 on, and nothing else in it listens. It runs no SSH server: an operator enters it from the Proxmox host. If one is ever added, it is reachable from the Management VLAN only.
- The tablet network may reach the container on TCP 443 and whatever the MDM and OS update services need. It reaches nothing else internal.
- Container egress is limited to:
  - the package repositories;
  - GitHub over HTTPS for a read-only fetch of the repository, or over SSH where the installation follows a private copy with a deploy key;
  - the Entra ID endpoints once Entra ID is a sign-in source;
  - the domain controllers once Active Directory is a sign-in source, on TCP 636, or on TCP 389 where plain LDAP was chosen;
  - the backup destination once an admin has set one: one host, on TCP 22 or TCP 445.

### Kiosk trust

- A tablet is enrolled by an admin generating a one-time code, entered once on the device. Admins can revoke a tablet instantly.
- Enrollment sets a random 256-bit token in a cookie marked `Secure`, `HttpOnly`, `SameSite=Strict`, with the `__Host-` prefix. The server stores only its hash. Chrome keeps no cookie longer than 400 days, so every `GET /` from an enrolled kiosk sets the cookie again, and a tablet in use never un-enrolls itself.
- Kiosk routes are write-only apart from three things a lobby needs: the check-out list, today's expected guests, and the names the page suggests for who you are visiting. No kiosk route returns a closed visit, a visit of another day or site, or any field of a visit beyond the check-out list's four. Of an expected guest it returns the four fields that guest's host typed, and of staff a display name.

### Staff access

Who may sign in, and as what:

- **Two roles.** An Administrator reaches everything, at every site. A Host reaches the visits, the export and the expected guests of the sites assigned to them, can close an open visit there, and reaches nothing else: not the NDA text, the tablets, Verify, the backups, the users or the sign-in sources. Every route names the role it needs.
- **Three sources.** Entra ID, Active Directory, and local accounts. An Administrator turns the first two on and off on one page. Local accounts are always there, so a wrong setting on that page never locks everyone out.
- **The role comes from the source, at every sign-in.** For Entra ID it is one of two app role values in the ID token's `roles` claim. For Active Directory it is membership of one of two groups, nested membership included. For a local account an Administrator sets it. Someone who holds both is an Administrator, and someone who holds neither is refused.
- **A Host's sites are assigned in the app,** by an Administrator, person by person. A Host with no site sees no visits. A person can be assigned as soon as the app knows of them: a local account when it is made, a member of the Active Directory Hosts group after the day's read, anyone else after their first sign-in.
- **The sign-in page** takes a name, a password and the second factor's code, which an account without one leaves empty, and shows Sign in with Microsoft when Entra ID is on. A name is looked for among the local accounts first and in Active Directory after, so a local account is never shadowed by a directory outage.

Entra ID:

- OIDC authorization code flow with PKCE against the authority an Administrator enters for the tenant, validating state, issuer, audience, nonce, and signature.
- Assign each of the two app roles in Entra to one directory group, which avoids the group-claim overage problem. Suggested names: `App_VisitorKiosk_Admin`, `App_VisitorKiosk_Host`. Multi-factor is enforced by Conditional Access, not by the app.
- A person's name is the token's `name` claim, which is the display name, and their sign-in name only where a token carries none: a Host's name is what a tablet suggests to a guest, and an address is not for a lobby.

Active Directory:

- LDAPS on TCP 636 is the default and what the page recommends: TLS 1.2 or newer, the server's certificate checked against the authority certificate an Administrator pasted, and no way to turn that check off. There is no StartTLS.
- An Administrator may choose plain LDAP on TCP 389 instead, for a directory that offers nothing else. Names and passwords then cross the network unencrypted, and the page says so where the choice is made and for as long as it stands.
- The app binds as an account that can only read, finds exactly one enabled user whose `sAMAccountName` or `userPrincipalName` is the name typed, with the name escaped for the filter, and then binds as that user with the password typed. An empty password is refused before any bind, since a directory takes one as an anonymous bind and answers success.
- The two groups are named by their distinguished names. Membership is asked of the directory for each, with the rule that follows nested groups (**verify**: `1.2.840.113556.1.4.1941` against Active Directory itself: the lab's stand-in directory follows the rule by its own code).
- The same account reads, once a day and whenever the page is saved, the members of the Hosts group and of the group chosen for each site's suggestions: their enabled people, nested groups included, by `displayName`. A read that fails keeps the lists as they were and raises `directory_failed`. A site without a group, and every site while the directory is off, suggests its Hosts alone.
- Every call to the directory has a five second timeout.

Local accounts:

- A password is stored as its PBKDF2-HMAC-SHA256 hash, 600,000 rounds, with a salt of 16 random bytes, from the standard library's `crypto/pbkdf2`. A wrong name costs the same work as a wrong password and gets the same answer. With Active Directory on, a name that is no local account is asked of the directory after that work, so a sign-in then takes longer for such a name than for a local one: a local account is looked up first so that a directory outage never shadows it, and the directory is never sent a local account's password.
- **The first account.** A database with no user gets one at startup: the local Administrator `admin` with the password `password`. Its first sign-in leads to one page and nowhere else until it has set a password of its own, and that page then offers the second factor. While an Administrator's account has a password it was given and did not choose, `/healthz` carries `default_password` and every Administrator's page says so.
- The last enabled local Administrator cannot be disabled, demoted or removed.
- **The way back in.** An operator who is root in the container makes the empty file `/var/lib/visitor/reset-admin` and restarts the service. Startup puts the account `admin` back as a first account, enabled, with the default password and no second factor, removes the file, and says so in the log.

The second factor:

- A time-based one-time code (RFC 6238, SHA-1, six digits, thirty seconds) from an authenticator app or a password manager, built from the standard library. A code is accepted once.
- It is offered on the account page to every account whose password is checked here or in Active Directory, and the page says why to take it. Nobody is made to, unless an Administrator turns on the switch of the sources page that requires it: an account without one is then held to its account page until it has one. Entra ID's second factor is Entra ID's, by Conditional Access.
- Enrollment shows the key as a QR code and as text, so that it goes into an app with a camera and into a password manager alike, and the factor is on once a code of that key was entered. Turning it off takes a code. An Administrator can clear another account's, for a phone that is lost.

Sessions and the log:

- Sessions are server-side, expire after 30 minutes idle and 8 hours absolute, and ride in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`. Lax, not Strict, because a Strict cookie would not survive the redirect back from Microsoft's sign-in.
- A request that a page's script makes by itself, to renew what the page shows, is answered and is no use of the session: a page left open on a screen signs out after 30 minutes like any idle one, and then shows the sign-in. The browser says which request is which, in `Sec-Fetch-Dest`, a header no script can set.
- A session names a user, and every request reads that user's role, sites and disabled flag anew, so what an Administrator changes applies to the next request. What the source changes (a role taken away in Entra ID or Active Directory) applies at the next sign-in, eight hours later at most.
- Every staff action (view, export, staff check-out, an expected guest entered or removed, NDA publish, enroll, revoke, verify, everything on the backup, users and sources pages, and every sign-in, refused ones included) is logged with the user's identity.
- The sources' settings are files in the `auth/` folder of the data directory, owned by the service user, mode 0600. No snapshot carries them, and a restore or a reset leaves them as they are. The client secret and the directory account's password are written once and never shown again.
- The users themselves are in the database, so a snapshot carries their password hashes and second-factor keys to wherever it goes.

### Web hardening

- Headers: `Strict-Transport-Security`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a `Permissions-Policy` that denies camera, microphone, and geolocation.
- An uploaded file is kept as what its content is, never as what its name or the browser said: a logo is a PNG or a GIF whose header reads, or an SVG that is well-formed, is an SVG and declares no entities; a background is a PNG, a JPEG, a GIF, an MP4 or a WebM.
- A page shows a logo only as an image, where nothing in an SVG runs and nothing of the page's style reaches into it, and the file's own route answers with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`, so that an SVG opened by itself is as inert.
- Cross-site request protection on every state-changing route uses `http.CrossOriginProtection`, with no bypass patterns.
- All input is validated server-side for type, length, and character set. All output goes through `html/template` contextual escaping. All SQL is parameterized.
- The CSV export treats every guest-typed field as hostile to a spreadsheet: a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so nothing typed in the lobby runs as a formula on an admin's computer.

### Host and process

- The container is unprivileged, with nesting off and no bind mounts from the host.
- The service user owns only `/var/lib/visitor/`. The binary and config are root-owned and not writable by the service.
- **The service asks.** The service changes nothing about the container. What an Administrator sets about the web server, its certificate and the update schedule, the service writes into `system/` in its data directory, as choices out of fixed lists and, for a certificate, one file that holds it with its chain and its key.
- **Root decides.** Root's own run is `visitor system`, started each minute from root's crontab, the only code of the binary that runs as root. What cron starts hands the minute to a process of its own, `visitor system watch`, and returns. That process stays for its minute: it runs once, and again the moment the request or an offered certificate changes, so that what a page asks for is under way within seconds. One such run watches at a time.
  - It reads `system/` through `os.Root` of the data directory, takes the request only if every field is known and every choice is one of the lists, and parses and checks a certificate and its key itself.
  - The web server's configuration is text that run makes from the checked values. Nothing an Administrator typed reaches it but a host name whose characters were checked.
  - Before the change counts, Caddy validates it as Caddy's own user, is started again, and answers the service's health through it. Otherwise the files are put back.
  - No request can be written that turns TLS below 1.2 on, removes forward secrecy, or turns Caddy's admin endpoint on. With that endpoint off, nothing on the container reconfigures Caddy but this run.
- Caddy holds a request for up to 15 seconds while the service's socket is away, so a restart of the service, which every release brings, is a pause for a tablet or a staff page and not an error.
- File access from the service goes through `os.Root` scoped to the data directory. The two things that cannot are named by paths the service builds itself from that directory: SQLite opens its files by path, and `scp` and `smbclient` are given the paths of the key, the host key and the credentials file.
- **Secrets** live in root-owned files with mode 0600, never in the repository, logs, or error pages.
  - A new installation has none: it reads a public repository. One that follows a private copy has one, its read-only deploy key.
  - The certificate's key is root's as well, and readable by Caddy's group. One that an Administrator uploads lies in the service's data directory until root's run has looked at it, a minute at most, and the key of a signing request made on the Certificate page lies there until its answer comes. No page shows a key.
  - What an Administrator enters at run time is the exception, and is kept as files of the service's user: a backup destination's credentials ("Backups"), and the sign-in sources' two, the Entra ID client secret and the Active Directory account's password ("Staff access").
- The service cannot change its own log. Its output is a pipe, and a root process at the other end appends each line to a root-owned file, so the service can add a line and never alter one.
- Logs never contain visitor names or emails, a password, or a second factor's code. Log the visit id and the user's id instead.
- Each requirement of this section is held by a test or by an assertion of the end-to-end run, and the container was walked against the CIS distribution-independent Linux benchmark as far as it fits Alpine in an LXC. The exceptions are among the trade-offs in `docs/DECISIONS.md`.

## Backups, restore and reset

The container is disposable and is never backed up as a whole: one script rebuilds it, so the database is the only thing worth keeping. Backing that up is an admin's choice, made on one admin page, and everything is off on a fresh install. While no backup leaves the container, every admin page carries a plain notice: "Backups are off. Visit records exist only in this container.", or, with a schedule and no destination, "Backups stay in this container. Visit records exist only in this container." It is a notice and not an alert: a choice, not a fault.

The page has three parts:

- **Schedule.** Off, or daily at a time the admin picks, read in the time zone of the first site. A backup is due whenever the newest scheduled time has passed without one that worked, so a schedule that was just turned on makes its first backup within a minute, and a failed one is tried again an hour later.
- **Destination.** This container only, SSH, or SMB.
- **By hand.** Back up now, Download, Restore, Reset.

### Backups (**must**)

- One job does every backup. It writes a snapshot with `VACUUM INTO` to a file named for the weekday (`visitor-monday.db`, in the `snapshots/` folder of the data directory), then copies that file to the destination under the same name. Seven files are kept in each place, each replacing the one of a week before, with no clean-up code. The scheduler runs the job, and Back up now runs the same job, which is also how a new destination is tested.
- **SSH.** The admin enters host, port, user and folder. The service makes its own key pair once with `ssh-keygen` and the page shows the public key to install on the target, so no secret is typed or displayed. The target's host key is recorded at the first successful connection (`StrictHostKeyChecking=accept-new`) and shown as a fingerprint to compare. A host key that changes afterwards fails the copy, until an admin ticks "forget the recorded host key" on the same form because the target was rebuilt.
- **SMB.** The admin enters server, share, folder, user, domain and password. The password is written once and never shown again. The copy uses `smbclient`, which needs no mount (an unprivileged container cannot mount a share), with SMB 3 or newer and encryption required.
- The copy is done by the system's own `scp` or `smbclient`, started by the service as its own unprivileged user, with a fixed path, a fixed list of arguments, an empty environment and a timeout, never through a shell. Neither program reads a configuration file, and the SMB password reaches `smbclient` in a credentials file, never on a command line.
- Every field an admin enters is checked against a strict allow-list before it is stored: letters, digits, dot, hyphen and underscore for host, user, share and domain, those plus the forward slash for the folder, and none may start with a hyphen. Nothing an admin typed can become an option or a command.
- The backup settings, the key pair, the recorded host key and the SMB credentials are files in the `backup/` folder of the data directory, owned by the service user, mode 0600. They are not in the database, so no snapshot carries them, and a restore or a reset leaves them as they are.
- A failed backup raises `backup_failed`, which clears on the next success. The page shows the time and result of the last one.
- **Download** takes a fresh snapshot and sends it to the admin's browser as one file.

### Restore and reset (**must**)

A restore replaces the database with a snapshot the admin uploads. A reset replaces it with an empty one: no visits, no NDA text, no enrolled kiosks, and the sites, the settings and the look as they were. It exists to clear test data before going live. Both replace the whole record, so both are hard to do by accident and impossible to do unseen:

- **An upload is checked before anything changes.** It is streamed to a file in the data directory, opened read-only with `trusted_schema=OFF`, and has to pass every test: SQLite's `integrity_check`; the kiosk's `application_id`; a schema version no newer than the running binary's; tables, indexes and triggers exactly as the migrations make them for that version, so a file whose append-only triggers were removed is refused; and Verify. A file that fails is deleted, the page says which test failed, and the database is untouched.
- **The swap happens at startup.** An accepted upload, or a reset, is staged as a pending file and the service shuts down gracefully; the supervisor starts it again, and startup puts the new database in place. No handler ever swaps a database under running requests. The old database stays where it is until the last step, which is one rename, so a start that is cut short anywhere is finished by the next one. A staged file that cannot be put in place is dropped with an error in the log, and the service goes on with the database it had.
- **The record says it happened.** The first event written to the new database is a `restore` or `reset` event whose `replaced head` is the last `row_hash` of the chain it replaced, so the chain itself shows that an earlier record existed and where it ended. The log line names the admin and both heads. The admin who did it can remove neither.
- **Each asks twice.** Each has its own form and needs the admin to type the service's host name before the button works. The browser holds the field to that name with no script, and the server checks it again before it reads the file.
- **Everyone signs in again afterwards.** A restore brings the users of the snapshot with it. After a reset there are no users, so the first account is made again, with its default password.
- **A restore keeps the tablets of this installation as they are.** A tablet enrolled here stays enrolled, whether or not the snapshot knew it, and one that was revoked here stays revoked: a restore registers no kiosk again and undoes no revocation that this installation knows of. A tablet that only the snapshot knows stays as the snapshot has it: on an installation that holds no row for it, a rebuilt kiosk or one after a reset, the snapshot's enrollments come back, a tablet that was revoked after the snapshot among them, and it is revoked there again on the Kiosks page. After a reset every tablet shows the attention page until an NDA text is published and the tablet is enrolled again.

What a restore cannot promise: an admin can upload a database whose chain was rebuilt from the start, and it will pass Verify. That is the limit stated for the chain in "The record", and the same anchors answer it: the `restore` event and the log line cannot be avoided, and a head recorded before the restore will not be found in a rebuilt chain.

### Safety copies (**must**)

Before the database is migrated, restored over or reset, the service keeps a copy of it in the data directory, named for what it preceded: `before-migration.db`, `before-restore.db`, `before-reset.db`. A newer copy of the same name replaces the older, and the scheduler deletes each after seven days. Until then, a wrong step can be undone by someone with a shell on the container.

## Perpetual automatic updates

The container updates itself, unattended, every night unless an Administrator set other days or another hour on the Updates page, and rolls back if the service is unhealthy afterward. There is no CI system: code is checked in the lab and pushed to GitHub. A release is a version tag on `main`; the container fetches the newest one, builds it from vendored source, and swaps it in.

Releases are not signed. What the container trusts is the repository: whoever can push to it can ship code to the kiosk. That one trust root is protected where it lives: multi-factor sign-in on the GitHub account, rules on `main` and on the release tags, a fetch from the container that can only read, and the rule that a release tag must sit on `main`.

What a person does: run the release command for a new version of the app, merge Dependabot's pull requests and release them, and renew the certificate once in its lifetime. Everything else stays current by itself: the Alpine base, Caddy, the Go toolchain and git by each update run's upgrade, the Go standard library by a rebuild of the running release, the database schema by the migrations at startup, the kiosk page by its own reload, and the tablet by its MDM.

Dependabot opens pull requests for the Go modules and raises alerts for vulnerable ones. They are never auto-merged: with no CI, nothing tests a dependency update automatically. Dependabot detects a vendored Go module by itself and updates the committed `vendor/` directory in the same pull request.

### Releasing (**must**)

- `scripts/check.sh` is the single quality gate: `gofmt` check, `go vet`, `staticcheck`, `shellcheck`, a search for em and en dashes, tests with the race detector, the kiosk page and the staff pages played in a headless browser, `govulncheck`, the benchmark gate, and a release build. Any failure exits non-zero. It runs where Go is installed, which is a lab container and never the workstation.
- `scripts/release.sh vMAJOR.MINOR.PATCH` is the only way a release is made. It refuses a working tree that is not clean and level with `origin/main`, a version without its section in `CHANGELOG.md`, and a tagger whose address is not a GitHub noreply address, runs the check and the end-to-end test in the lab, and only when both pass creates the annotated tag and pushes it. The tag therefore means "this commit passed". There is no Git hook.
- Modules are vendored with `go mod vendor` and committed. Every build uses `-mod=vendor`.
- `main` on GitHub rejects force pushes and deletion, and tags matching `v*` cannot be moved or deleted. The kiosk does not rely on those rules alone: its fetch never forces, and a run that the fetch stops raises `update_failed`.

### Update run (**must**)

One root-run script, `deploy/update/visitor-update`.

- **When it runs.** Root's minute run starts it when the schedule says so, with a random delay of up to half an hour, and within seconds when an Administrator presses Update now, which the page shows at once as a run that was asked for. With automatic updates turned off it runs only then, the package upgrades included, and the Updates page says so.
- **What it writes.** The run writes what it does, step by step, to a file the service can read, `/var/lib/visitor-update/log`, and the Updates page shows it as it is written, in a console that stays at the newest line and can be scrolled back. A credential in the repository's address is taken out before a line is written. The file holds one run, the one under way or the last, and at its end the run adds it to `/var/log/visitor-update.log`, which keeps every run.
- **A look.** Check for updates starts the same script with `--check`: a look goes the way a run goes, step for step, and acts on nothing it finds. The upgrade is simulated, the release Update now would build is named and not built, and the status file and the alerts stay as they were. A run that finds nothing newer does what a look does, in about a second.

The run:

1. Check the certificate's expiry.
2. Run `apk update` and `apk upgrade --available` from the official repositories, and restart Caddy when the upgrade put another program file in its place.
3. Fetch `main` and the release tags from the repository in `/etc/visitor/repository`, else the project's own on GitHub: over HTTPS with no credential, checked against the system's certificate authorities, or, where the installation follows a private copy, over SSH with its read-only deploy key and that host's pinned key. The fetch never forces: a `main` that moved backwards or a tag that moved stops the run.
4. Pick the target: the highest `vMAJOR.MINOR.PATCH` tag that is on `main`, is higher than the running release, and is not recorded as failed. If there is none but the Go package changed, or the processor is of another level than the running release was built for, the target is the running release, rebuilt.
5. Build the target from a clean export, as a dedicated build user, with `CGO_ENABLED=0`, `-trimpath`, `-mod=vendor`, `GOPROXY=off`, and `GOTOOLCHAIN=local`, injecting the tag and commit with `-ldflags`. On x86-64 the build is for the level of the container's own processor (`GOAMD64`, `v1` to `v4`, told by the flags the kernel names for it), so the program uses what that processor has. Tests do not run here: they ran in the lab before the tag existed.
6. Install the release as a folder of its own, named for the tag, the commit, the Go that built it and the level it was built for, which holds the binary and the release's own Caddyfile, service script, log rotation and update script. Validate the Caddy configuration. Then move one link, `current`, to the folder, in one rename, and restart the service, and Caddy when its configuration or its package changed. Everything the system uses of a release is reached through that link, so the script and the configuration are updated, and rolled back, with the binary.
7. Ask `/healthz` through Caddy for up to 60 seconds, each try given 5, until it answers 200 with the target's version. The question is asked under the name the web server is held to, else the settings file's, else `localhost`.
8. On failure, move the link back, restart, recheck, and record the tag as failed with the Go that built it, so that only a higher tag, or a rebuild with another Go, is tried after it. If the previous release fails the same check, a system package is the cause: say so and stop. On success, keep the release before this one and remove the older ones.
9. Write the outcome of the run to a root-owned status file that the service reads. A step that fails becomes `update_failed`, and so does a newest release that is recorded as failed, for as long as it is the newest: the alert means that the newest code is not what is serving. A certificate within 30 days of expiry becomes `certificate_expiring`.

The container shares the host kernel, so no update on it ever needs a reboot.

A release built for a level starts on no processor below it, which a container that was moved to another host can meet. Root's daily jobs start the update run in that one case, and it builds the running release again for the processor it finds.

A broken system package has no automatic way back: Alpine keeps only the newest version of a package, and the container has no backup to return to. The kiosk stays down, the lobby signs guests in on paper, and a person fixes the package or waits for its fix. The records are not at risk: a package update never touches the database.

### Rules that keep updates safe (**must**)

- Migrations only add: a new table, a new index, a new column that is nullable or has a default. Nothing is renamed, dropped or changed in type, and every statement names its columns. An older binary therefore runs against any newer schema, so a rollback is safe however many releases apart the two builds are.
- Each migration runs in one transaction.
- `GOTOOLCHAIN=local` means Go never downloads a toolchain, and `GOPROXY=off` makes any download a build error. With cgo off a Go build runs no code from the modules it compiles, so there is nothing further to sandbox.
- The build user has no access to `/var/lib/visitor/` and no login shell, and the service user cannot write the binary or the build directories.

### Alerts

Version 1 pushes an alert to no one. An alert is a code in `/healthz`, a banner on every Administrator's page that renders the same list, and an error in the log. Email delivery comes with phase 2. A monitor can be pointed at `/healthz` at any time with no change to the code.

## Operations

- **Provisioning.** `deploy/provision/` is one idempotent script that takes an empty Alpine container to a serving kiosk. Running it twice changes nothing. The container keeps no clock of its own to synchronize: it shares the host's. The script:
  - configures the repositories and installs Caddy, Go, git, the SSH and SMB clients, and the few tools the scripts themselves use;
  - creates the users and the data directory;
  - notes the repository it was cloned from as the one the kiosk follows;
  - installs what the operator brought in an optional root-only seed folder: a certificate with its key, the settings file, another repository's address, a deploy key;
  - makes a self-signed certificate where none was brought;
  - sets the container's time zone to the settings file's first site;
  - makes the links that lead into the current release;
  - runs the update script once, which builds the first release exactly as it will build every later one and puts the minute run into root's crontab.
- **Rebuild.** Create a container from the empty template, run the provisioning script, sign in as the first account, and restore the newest snapshot on the backup page, which brings the users and the kiosks back; then enter the sign-in sources again, which no snapshot carries. That loses the visits since the snapshot. When the old container's disk can still be read, nothing is lost: copy `/var/lib/visitor/` off it (from the Proxmox host when the container does not start) into the new container before its service first starts. `deploy/README.md` has the steps, and the lab rehearses the rebuild from a snapshot.
- **Logging.** The service's log is `/var/log/visitor/visitor.log`, rotated weekly and kept for two years. Fields: time, level, request id, route, status, duration, kiosk id or admin id, visit id. Caddy keeps no access log, since a search's URL can hold a visitor's name. Forwarding to the SIEM is a later addition and must not require code changes.
- **Retention.** The scheduler purges `visitor_detail` rows older than the configured period, within a minute of their passing it or of the period being shortened. A purged visit's details live on in the scheduled snapshots for seven more days, in a safety copy for up to seven, in any file an admin downloaded, and at the backup destination for as long as that place keeps its own history. The documented retention period has to account for the longest of these, and the destination has to be a place where a file can truly be removed.
- **Export.** The CSV export of a date range, an Administrator's for every site and a Host's for their own, is the evidence of visitor and physical access logs that an assessment asks for.
- **NDA changes.** Publishing new NDA text creates a new `nda_version` and its `publish` event. Earlier visits keep pointing at the text they actually agreed to.
- **Tablet replacement.** Revoke the old kiosk in the admin view, enroll the new one with a one-time code. No data moves, because none lives on the tablet.
- **Certificate.** Issued by the organization's own authority and uploaded on the Certificate page, as whatever files the authority or Windows gave: root's run checks it, installs it as root-owned files that Caddy loads, and starts Caddy again, which takes under a second. The page can also make the key and the signing request, so that no key travels. Renewal is the same upload, once per certificate lifetime.

## Performance requirements

The workload is a handful of visits per hour, so the targets are about a kiosk that feels instant on a modest tablet and a service that stays small.

| Budget | Target |
| --- | --- |
| Kiosk first load, total transfer | Under 100 KB compressed, with a site's full list of 1,000 suggested names in the page |
| Kiosk screen-to-screen transition | Instant, with no network request between screens |
| Requests per page load | 4 or fewer, the page's icon among them |
| Server handler time, 99th percentile | Under 50 ms |
| Service memory at idle | Under 50 MB resident |
| Cold start to healthy | Under 2 seconds |
| Release binary | Under 30 MB |

The first load and its requests are counted without what an Administrator uploaded: a logo and a background are theirs to weigh, inside the limits of "Limits", are asked for after the page is drawn, and are kept by the browser for good.

How to meet them (**must**):

- Static assets are embedded in the binary and served under `/static/{version}/`, where the version is the build version, with `Cache-Control: public, max-age=31536000, immutable`. A new release busts the cache with no hashing step and no build tooling.
- The stylesheet is the one asset an Administrator can change, through the theme. It is served under `/look/{look}/`, cached the same way, where the look is the name `/healthz` carries.
- HTML is served `no-store`.
- Caddy handles compression (`zstd`, `gzip`) and HTTP/2; the Go service does neither. HTTP/3 is off by default: Chrome does not use it with a certificate from a private root, and it would open UDP 443 for no effect.
- The check script enforces the handler time and the binary size as absolute budgets, with no stored baselines.

## Repository and testing

One repository holds the service, the frontend, the deployment scripts, and the lab harness, so a single commit describes the whole system.

```text
cmd/visitor/            main package: wiring only
internal/visit/         domain types, validation, canonical serialization, hashing. No I/O
internal/store/         SQLite access, migrations, Verify
internal/kiosk/         guest handlers and templates
internal/admin/         staff handlers, roles, export, expected guests, the backup, users and sources pages
internal/auth/          the sign-in sources: OIDC, LDAP, local passwords and the second factor; the only package that imports the OIDC and LDAP modules
internal/backup/        copies a snapshot to SSH or SMB; the only package of the service that starts another program
internal/certs/         reads a certificate, key and chain in any form, checks them, makes a self-signed one and a signing request; the only package that imports the PKCS #12 module
internal/system/        what an Administrator asks of the container: the web server's choices and the text they make, the update schedule, the request and root's answer
internal/apply/         root's own run, `visitor system`: checks the request again, applies it, puts it back when it fails, starts the update run
internal/notify/        Notifier interface and its logging implementation
internal/oidctest/      a stand-in identity provider for the tests and the lab; never in the binary
internal/ldaptest/      a stand-in Active Directory for the tests and the lab; never in the binary
internal/browsertest/   drives a headless Chromium for the tests of the two pages' scripts; never in the binary
internal/sched/         the in-process scheduler
internal/web/           middleware: headers, limits, logging, cookies, the rate limiter, the alerts and the health route; the theme and the stylesheets it is served with
internal/settings/      what an Administrator set: read from the store, validated, held for every request, changed in one place
internal/media/         the logo and the background an Administrator uploads: checked for what they are, kept as files, served as images
web/                    the frontend, embedded: web.go names the three folders below and draws an icon
web/static/             hand-written CSS and JavaScript
web/icons/              the icon library: one sprite and its list
web/templates/          html/template files
migrations/             numbered .sql files, embedded
vendor/                 vendored modules, committed
deploy/caddy/           Caddyfile, as the defaults make it
deploy/openrc/          service script
deploy/provision/       idempotent container setup script
deploy/update/          update, build, and rollback script
deploy/README.md        the operator's reference: setup, recovery, rebuild
scripts/check.sh        the single quality gate
scripts/release.sh      check, end-to-end test, tag, push
scripts/lab/            Proxmox lab harness
.vscode/tasks.json      tasks for check, e2e, release and reap
.github/dependabot.yml  dependency update configuration
docs/DESIGN.md          this guide
docs/DECISIONS.md       the standing decisions and their reasons
CLAUDE.md               pointer to the guide and the always-on rules
```

Code standards (**must**):

- Packages are small with one clear job.
- Errors are wrapped with context and handled once. No panics outside `main`. No global mutable state.
- Every exported identifier has a doc comment. Comments explain why, not what.
- Handlers depend on small interfaces, so tests run against a real in-memory or temp-file SQLite database, not mocks.
- Shell scripts are POSIX `sh`, pass `shellcheck`, and start with `set -eu`.
- No em dashes or en dashes anywhere: code, comments, templates, guest-facing text, or documentation.
- Dependency direction:
  - `visit`, `web`, `notify`, `sched`, `backup`, `certs`, `media`, `oidctest`, `ldaptest` and `browsertest` import nothing internal.
  - `store` imports `visit`. `settings` imports `visit`, `store`, `web` and `media`. `auth` and `system` import `certs`, and `apply` imports `system` and `certs`.
  - `kiosk` and `admin` use the types of `store`, and hold the store itself through a small interface that each declares, which lists everything that package can do to the record. They never import each other.
  - `cmd/visitor` is the only place that wires concrete types together.
- `cmd/visitor/rules_test.go` fails if an import breaks this direction, if a package other than `store` imports the SQLite driver, one other than `backup` and `apply` imports `os/exec`, one other than `auth` the LDAP module or one other than `certs` the PKCS #12 module, or if `go.mod` requires a module outside the dependency budget.

Tests (**must**):

- **Unit tests** for validation, the canonical serializer against its golden vectors, hash chain construction, migration ordering, and session expiry. Fuzz tests on the form decoder and the serializer.
- **Handler tests** for every route, including the negative cases: unenrolled kiosk, revoked kiosk, oversized body, bad origin, a repeated check-in, a check-in against a replaced NDA, a late undo, an export of a name that starts with `=`, and a backup field outside its allow-list.
- **Role tests:** every `/admin` route asked as an Administrator, as a Host of the site, as a Host of another site, as a disabled user and as nobody, against a table that says what each must get. A route that is in the mux and not in the table fails the test.
- **Sign-in tests:**
  - a local password right and wrong and the same answer for an unknown name, the attempt limit, the first account's forced change, the second factor with a code early, late, repeated and stale, and the last local Administrator refusing to be disabled;
  - the Active Directory source against `ldaptest`, a stand-in that speaks LDAP over TLS: nested groups, an empty password that never reaches the directory, a name with filter characters, two matches, a user in neither group, an account disabled in the directory, a wrong authority, and a directory that does not answer;
  - RFC 6238's test vectors for the codes.
- **Expected guest tests:** a Host enters one for their site and not for another, the tablet lists it on its day only and returns of it the four fields its host typed, a check-in from it removes it, and an unused one is gone after midnight.
- **Staff check-out tests:** a Host closes an open visit of its site and of no other, the pages and the export say that staff closed it, the log names who did, and the tablet cannot undo it.
- **Suggestion tests:** a site's group read through the sources page against `ldaptest`, nested groups included and a disabled person left out, the Hosts of the site added and an Administrator not, a group of more than 1,000 leaving the last read's names and raising the alert, a group taken away and a directory turned off leaving the Hosts alone; the page holding its own site's names as escaped text; the page's weight and time with 1,000 names.
- **A browser test of the kiosk page,** since nothing else runs its script: a headless Chromium in the builder loads the page from the handlers and is driven through a check-in, a check-out with Undo, a check-in from I am expected, the idle reset, the wait for the end of a long NDA text, the reload on a new NDA text while idle and of a page an hour old, which brings the names of the last read, the new text arriving in place while a guest types and while one reads, and the reload on a revoked kiosk. It needs no module: the browser is driven over a pipe.
- **A browser test of the staff pages,** for the same reason: the console takes a run's lines as they are written without the page loading again, stays at the newest and keeps the place of a reader who scrolled back, and the page loads whole when the run ends; Copy takes the console's text; Revoke asks first, with the cursor on Cancel; the list of kiosks renews itself until a tablet has entered its code; and a changed form asks before it is left, where a saved one does not.
- **A trigger test** that proves the triggers reject what they should.
- **Verify tests:** an edited event, an edited detail row, a detail row deleted without a `purge` event, and a chain cut short against a head recorded before the cut.
- **Backup tests** against a stand-in program: the arguments each transport is started with, a failed copy raising `backup_failed` and a later success clearing it, and that no page or log line returns the SMB password.
- **Restore tests,** one refused upload per check, then an accepted restore and a reset: the old database is kept aside, the new chain starts with the event that names the old head, and the backup settings are unchanged.
- **An upgrade test** that starts version N-1, writes records, upgrades to N, rolls back to N-1, and verifies the chain each time.
- **A purge test** that looks for the purged name in the bytes of the database file and its write-ahead log.
- **A budget test** that times every request a kiosk makes, the staff pages that count and list visits, and the scheduler's two looks, against a database file with a record of 5,000 visits, and holds each 99th percentile to the budget.
- **Certificate tests:** every form one comes in (PEM with any line endings and bag attributes, DER, bare base64, PKCS #12 with and without a password, a key in each encoding and under a password both ways), the chain put in order, each refusal with its reason, and the signing request with its answer. Fixtures are made by the tests and never committed.
- **Tests of root's run** in a container made of folders, with stand-ins for Caddy and the service manager: a change applied once, put back when Caddy refuses it or does not answer, a certificate taken and removed from the service's folder, everything a taken-over service could put there refused, a link in place of a file and of the folder, and when the update run is started. A test holds `deploy/caddy/Caddyfile` to what the defaults make.
- **The end-to-end deployment test** described under the lab harness.

## Lab test harness

The harness has API access to a lab Proxmox host and uses it to create, test, and destroy containers. All building and testing happens there, so the workstation needs only what Git for Windows brings: git, a POSIX shell, SSH and curl. The Proxmox API cannot run a command inside a container, so the harness gives each container a throwaway SSH key at creation and works in it over SSH.

| Command | What it does |
| --- | --- |
| `scripts/lab/check` | Runs `scripts/check.sh`, race tests included, in a Debian builder container with the Go release that `go.mod` names |
| `scripts/lab/go` | Runs one Go command in the builder against the working tree and brings the changed files back, for `go mod vendor` and `gofmt` |
| `scripts/lab/run` | Runs one shell command in the builder against the working tree, for a look at what a check alone does not show |
| `scripts/lab/e2e` | Proves the whole deployment in fresh Alpine containers, then destroys them. About a quarter of an hour. |
| `scripts/lab/show` | Leaves one kiosk running with the working tree's build, for a person to look at in a browser: provisioned once, then brought to each new build by its own update run, with its record, users and settings kept. `--new` starts it over. |
| `scripts/lab/reap` | Destroys any harness container older than 24 hours, and with `--all` every one |

The end-to-end run provisions a kiosk container from an empty template with the script an operator runs. The builder plays everything around it:

- a bare Git repository in place of GitHub, read over SSH with one key that can never write and over HTTP with none;
- a throwaway certificate authority in place of the internal PKI;
- the stand-in provider in place of Entra ID;
- an Active Directory over LDAPS, a small stand-in of the lab's own with a Hosts group nested in another;
- a small Go program, `scripts/lab/driver`, as an admin's browser and a lobby tablet.

A second container offers an SSH account and an SMB share that requires encryption. The run:

1. **Updates.** It pushes a good tag, a deliberately broken tag, and a tag that is not on `main`, and asserts in turn: deployed; rolled back and not built again on a second run with the alert raised, which a look then repeats step for step; ignored. Then a fixed tag, deployed with the alert cleared, and a rebuild for a changed Go.
2. **A visit and the transport.** It completes a check-in and a check-out over HTTPS, verifies the chain, and checks what the transport and the container are meant to be: TLS 1.3 only, the redirect on port 80, compression, no forged client address, no secret or log the service's user can reach, nothing listening but Caddy.
3. **Staff.** It signs in as the first account and is held to the change of its password, turns the directory on, signs in as a directory Host, checks that the Host sees their own site and is refused another, enters an expected guest and checks that guest in from the tablet, closes the visit as the Host, and finds the names of the site's directory group among the page's suggestions.
4. **Backup and rebuild.** It schedules a backup to SSH and to SMB, checks that the snapshot arrives, destroys the kiosk container, provisions a new one of the suggested size, restores the snapshot from the target through the backup page, and verifies the chain against the head recorded on the first kiosk.
5. **Again, and the budgets.** It provisions once more to show that nothing changes, resets, holds the service to its budgets for memory at rest and a cold start, and prints what it measured.
6. **Setup as the main page says.** A last kiosk is set up from a clone alone, with no key, certificate or settings: it serves, follows the repository it was cloned from, and its update run finds nothing newer to build.

Proxmox's Alpine template has no SSH server, so the harness makes its own lab template once: the official file, held to the checksum Proxmox publishes, plus an SSH server and nothing else. A production kiosk is made from the official template.

Guardrails (**must**):

- Lab settings (API URL, certificate fingerprint, token, node, storage, bridge, VMID range, templates) come from a `.env.lab` file that is in `.gitignore`. Nothing about the lab is committed.
- The scripts refuse to run unless the API host is the one the file allows and its certificate has the recorded fingerprint. Production Proxmox clusters are never a target.
- Every container the harness creates carries the tag `visitor-kiosk-lab` and a VMID inside the configured range. The scripts refuse to stop, modify, or destroy anything without both. The lab has no resource pools and its token is not limited to these containers, so this is the whole fence.
- The end-to-end run destroys what it created on exit, including on failure or interrupt.
- Two containers are kept between runs: the builder, so that a check takes a few minutes and not a quarter of an hour, and the one kiosk that `show` leaves running, so that a person can look at every change in a browser. `reap` removes both once they are a day old, and the next run makes them anew, the kiosk with an empty record. The builder plays GitHub and the PKI for the kept kiosk in a folder of its own, which no end-to-end run touches.
- The lab template is the one file the harness keeps on the host's template storage, under a name that carries its tag.
- Lab runs never use production secrets.
- Whoever works on the code runs `scripts/lab/check` before any commit that changes code and `scripts/lab/e2e` before any commit that changes `deploy/`, and `scripts/lab/show` after every commit, so that the kept kiosk runs what was just committed.

## Host notification (phase 2)

Version 1 ships only the seam: after a visit commits, check-in calls a small `Notifier` interface, whose one implementation writes a log line naming the visit by id. The host is text in version 1, picked from the page's suggestions or typed.

Phase 2 gets its own design pass before it is built. Its outline:

- The suggested names gain what a notification needs: the address of the person behind each, read from the directory with the name. A host the guest typed, who matches nobody, is announced to the site's channel without a mention.
- Check-in commits the visit and an `outbox` row in one transaction, then responds to the kiosk. A background worker delivers the notification, so a notification problem never delays or blocks the guest.
- Preferred transport: an Adaptive Card posted to one Teams channel through a Workflows webhook, naming the guest, company, site, and time, and mentioning the host. It carries no email address and no US person status. After 10 minutes of failed retries the worker emails the host through the SMTP relay and alerts IT once.
- IT alerts are delivered by email.
- **Verify before writing any Teams code.** Workflows webhooks are not offered in every Microsoft cloud. Confirm in the tenant by opening a channel's Workflows menu and looking for the "Send webhook alerts to a channel" template. If it is absent, the fallback is a Microsoft Graph call from the service, which needs its own decision because of the permissions involved.

## Done means demonstrated

A requirement of this guide counts as met when a test or a step of the end-to-end run shows it, not when the code for it exists. The tests are named for what they prove, the role table fails for a route nobody decided about, and the end-to-end run reads a provisioned container from the inside on every run, so none of it can go stale without a red run.

What no lab shows is listed in `docs/DECISIONS.md` under "What the lab cannot show", and what an organization settles before production under "Before production". The code waits for none of it.
