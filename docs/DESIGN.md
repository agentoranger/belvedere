# Belvedere: mission and design guide

Belvedere is a visitor check-in kiosk. Self-hosted guest management. At your service.

## Mission statement

Every guest who walks through the door is welcomed in under a minute, is shown plainly what they are asked to keep confidential, and can trust that their information is handled with care.

The organization gets a tamper-evident record of who visited, when, who hosted them, and exactly what they agreed to.

The system is small enough for one person to understand completely, and it keeps itself current and secure without hands-on maintenance.

## How to use this guide

Requirements marked **must** are binding. Where it says **verify**, check the mechanism against current upstream documentation or source before relying on it; if upstream cannot do what a requirement asks, stop and raise the conflict instead of working around it.

The guide records what the code cannot express: purpose, boundaries, choices and invariants. It does not repeat what the code states and a test enforces: the schema is in `migrations/`, the staff routes are one table in `internal/admin`, the packages and their allowed imports are one table in `cmd/visitor/rules_test.go`, the update run's steps are in its script, and each package states its purpose in its package comment.

`docs/DECISIONS.md` records the reasons, the trade-offs, what was left out, and what remains to settle before production. A **must** is never weakened without an entry there. `README.md` covers setup, `deploy/README.md` is the operator's reference, and `CLAUDE.md` repeats the rules for every change.

### What to read for a change

Every change: "Scope and principles", the "Service rules" or the "Frontend rules", and "Code standards" and "Done means demonstrated" in "Repository and testing". Then, by kind of change:

- **The guest's page:** "Frontend rules", "Guest flow", "Kiosk trust", the kiosk rows of "Routes" and "Limits", and "Performance requirements".
- **A staff page:** "Frontend rules", the pages in "Routes", the roles in "Staff access", "Web hardening", and the section on the page's subject.
- **The record and the store:** "Service rules", "The record", "Expected guests", "Rules that keep updates safe" (migrations), and Retention in "Operations".
- **Sign-in and the directories:** "Staff access", the sign-in rows of "Limits", and "Microsoft 365" for Entra ID.
- **Microsoft 365, email and Teams:** "Microsoft 365", "Email", "Notifications", and their rows of "Limits".
- **Auditing:** "Auditing", what the chain proves in "The record", and Logging in "Operations".
- **Settings and appearance:** "Configuration", "Limits", theme and branding in "Frontend rules", and uploads in "Web hardening".
- **The web server and certificates:** "Host and process", "Network", "Configuration", and Certificate in "Operations".
- **Backups, restore and reset:** "Backups, restore and reset", "Configuration" (what a snapshot contains), and "Kiosk trust" (keys after a restore).
- **Updates and releases, and the build of Caddy:** "Perpetual automatic updates", "Baseline", and "Host and process".
- **Provisioning and deploy:** "Operations", "Configuration" (`visitor.env`), "Network", "Host and process", and the end-to-end run in "Lab test harness".
- **Tests and the lab:** "Repository and testing", "Lab test harness", "Releasing", and "Performance requirements".

## Scope and principles

Version 1 covers check-in, NDA acceptance, check-out, expected guests, notifications to the person a guest visits, auditing to a syslog collector and to a SharePoint list, and staff pages for lookup, export, backups and administration, for all of an organization's sites from one instance. Staff are Administrators (everything) or Hosts (the visits of their assigned sites), and sign in through Entra ID, Active Directory, or a local account.

Out of scope for version 1: offline queuing, badge printing, photo capture, invitations sent to a guest, SAML, and any native Android code.

Principles, in priority order when they conflict:

1. **Integrity of the record.** A visit record is never silently altered or lost.
2. **Security by subtraction.** Every dependency, port, feature, and stored field has to justify itself. The default answer is to leave it out.
3. **Hands-off updates.** The container keeps itself current, unattended, with automatic rollback. Shipping a release takes one command.
4. **Respect for the guest.** The flow is fast, the wording is plain and warm, and the kiosk collects only what the organization needs.
5. **Boring technology.** Standard library first. No frameworks, no build chain for the frontend, no plugins.

Simplicity is how these principles are kept (**must**): one mechanism per job, and the smallest mechanism that does the job. Before adding a table, a route, a setting, a script or a background job, look for a way to meet the requirement with what already exists.

Dependency budget (**must**): the Go service uses the standard library plus exactly six direct third-party modules: `modernc.org/sqlite` (pure-Go SQLite), `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2` (OpenID Connect), `github.com/go-ldap/ldap/v3` (LDAP), `rsc.io/qr` (the two-factor QR code), and `software.sslmate.com/src/go-pkcs12` (PFX certificates). Transitive dependencies come with them; the tools named in `go.mod` do not count. The frontend contains no third-party code. A new dependency requires an entry in `docs/DECISIONS.md` first. `cmd/visitor/rules_test.go` enforces the budget.

## Baseline

Everything a kiosk is built from and runs on is kept at its newest release, with no waiting time (**must**). The container tracks Alpine's `latest-stable` release and installs Go and git from Alpine packages, so their new releases arrive unattended with each update run. So do the newest release of Caddy, which each kiosk builds itself, and that of every module that Caddy and the service are built from ("Update run"). `go.mod` declares `go 1.27`, the Go line that Alpine ships: when Alpine moves to the next line, `go.mod` and the code move to it at once. Rules (**must**):

- The binary embeds the time zone database (`import _ "time/tzdata"`), so a site's midnight does not depend on a container package.
- Every module in `go.mod`, the tools among them, is at its newest release, `modernc.org/libc` like any other. The check makes the update on a copy of the tree (`go get -u ./... tool`, then `go mod tidy`) and fails when `go.mod` or `go.sum` would change, or when the update cannot be tried. These are the versions the lab tests, and the ones a kiosk's build falls back on.
- The repository holds no module's source, Caddy's included, and names no version of Caddy. Every build takes the modules from the module proxy. `go.sum` holds the hash that each file of the service's modules must have, and Go's checksum database that of every other.
- `staticcheck` and `govulncheck` are `tool` dependencies in `go.mod`, run with `go tool`.
- The tests run in a Debian container in the lab, never on Alpine: the race detector requires glibc.

## Architecture

A tablet in kiosk mode loads a web app from one unprivileged Alpine LXC container. Caddy terminates TLS and proxies to a single Go binary, which holds all application logic and owns a SQLite database. The tablet's browser stores only its enrollment (a cookie and a key), no part of the record. Each tablet is enrolled to one site, and every record carries that site's code.

| Component | Choice | Notes |
| --- | --- | --- |
| Tablet | Android, locked to one URL in a kiosk browser | Managed by MDM. No app code on the device. |
| Container | Unprivileged Alpine LXC on a Proxmox host | 2 vCPU, 1 GB RAM and a disk of 8 GB, sized for the builds inside it; the service uses about 20 MB. |
| TLS and proxy | Caddy, built on the kiosk from its module | Upstream's standard build without plugins, with the newest modules and a validated cryptographic module. Listens on 443 and redirects 80. |
| Service | One static Go binary, `CGO_ENABLED=0`, assets embedded | A non-root user under OpenRC's `supervise-daemon`, on a Unix socket only Caddy can access. |
| Database | SQLite, WAL mode, `STRICT` tables | One file. |
| Kiosk frontend | Hand-written HTML, CSS and JavaScript | Rendered with `html/template`. No framework, bundler, CDN or web font. |
| Staff frontend | Same binary, route tree `/admin` | Two roles and three sign-in sources. |

### Service rules (**must**)

- Route with the standard `ServeMux` method and path patterns. Log with `log/slog` in JSON to stdout.
- Use the newest standard library APIs of Go 1.27 instead of hand-written or third-party code: `http.CrossOriginProtection`, `os.Root`, `crypto/rand.Text` for tokens, `signal.NotifyContext`, `sync.WaitGroup.Go`, `slices` and `maps`, and `testing/synctest` for anything time-dependent.
- Pass `context.Context` as the first argument through every request path and every database call.
- Open the database twice through `database/sql`: a write handle limited to one connection, whose transactions start IMMEDIATE, and a read-only pool.
- SQLite runs with `journal_mode=WAL`, `foreign_keys=ON`, `secure_delete=ON` and the kiosk's own `application_id`, all fixed. On the Database page an Administrator tunes four values from fixed choices that exclude `synchronous=OFF`, effective at the next start: `synchronous` (default FULL), the busy timeout (default 5 seconds), the page cache size and the checkpoint size (default SQLite's own).
- One in-process scheduler runs all periodic work. Every job brings the state up to date with the current time, is idempotent, and runs once at startup, so missed work is caught up. A failed job, including by a panic, is logged and retried one minute later and stops neither later jobs nor the service. Jobs that call another server run after the jobs that do not.
- Security headers are set in one Go middleware, not in Caddy, so they are tested with the handlers.
- The server sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` and `MaxHeaderBytes`, and wraps every request body in `http.MaxBytesReader`.
- On SIGTERM the server stops accepting connections, drains in-flight requests, checkpoints the WAL and closes the database.
- Only startup opens the database. It applies a pending restore or reset, then the migrations, removes sampled index keys from `sqlite_stat4`, and serves. The scheduler's first job verifies the hash chain.
- Settings saved in the database are read through `internal/settings` and take effect on the next request. No setting is required for startup: with none, the staff pages show what is not yet configured.
- `/healthz` is the only status route: 200 while the process is up and the database accepts a write transaction, 503 otherwise, and no visitor data. Its JSON body holds `status` (`ok`, or `degraded` in every 503 and in a 200 while an alert is raised), `version` (tag and commit), `nda` (the SHA-256 of the current NDA text, empty while none is published), `look` (changes with each build and with any page content an Administrator changes), and `alerts`, a list of fixed codes: `chain_broken`, `update_failed`, `certificate_expiring`, `tls_failed`, `acme_failed`, `backup_failed`, `disk_low`, `default_password`, `directory_failed`, `m365_certificate_expiring`, `mail_failed`, `mail_refused`, `teams_failed`, `syslog_failed`, `syslog_certificate_expiring`, `sharepoint_failed`.

### Frontend rules (**must**)

Supported browsers are those still updated by their vendor: on the tablet, Chrome 137 or later on Android 10 or later; for staff, a desktop Chrome, Edge or Firefox.

**Every page, and the tablet's pages:**

- Plain ES modules, modern CSS (custom properties, nesting, logical properties, `dvh` units), and the system font stack. No transpiling, no polyfills, no inline scripts or styles, and no vendor prefixes except the tablet's `-webkit-tap-highlight-color`.
- Screen changes use the View Transitions API and respect `prefers-reduced-motion`. Hidden screens are `inert`. Network calls use `fetch` with `AbortSignal.timeout`, except a staff page's post, which the server's timeouts bound.
- On the tablet's pages, inputs set `inputmode`, `autocapitalize`, `enterkeyhint` and `autocomplete="off"`, and no visitor data is written to browser storage. There and on the Staff Sign-in page, touch targets are at least 48 px; the tablet's layout works in both orientations. Contrast meets WCAG AA on every page.
- Each page's JavaScript is one module with a line budget: 320 lines for the kiosk page, 110 for the staff pages, and 50 for the page a device receives before it is enrolled, which stores the tablet's key. Comment lines and blank lines are not counted, and no line is longer than 100 characters. A test enforces each script's budget and the line width. If a script exceeds its budget, the design is wrong: a budget is never raised to fit code, and code is never packed to fit a budget.

**Staff pages, how they behave:**

- **Complete without JavaScript.** Server-rendered forms and tables; every change is a form post whose response is a complete page; no route serves a page fragment.
- **`web/static/admin.js` adds only what a form cannot do,** each feature enabled by an attribute: `data-live` (refresh every given number of seconds; a refresh that comes due while the page is hidden is made once it is shown; with `data-tail`, text only grows), `data-confirm` (confirm an action that cannot be undone), `data-copy`, `data-guard` (confirm before unsaved changes are discarded, also those of a form that was refused or only previewed; a refresh leaves the form as it is while it has any, and so does the one action that the attribute can name, which goes ahead), `data-now` (submit on change), `data-off` (a choice disabled while a field matching the given selector is checked), `data-plain` (a form that is left to the browser). It also reports the browser's time zone in the cookie `zone`, in which the server writes every time; without it, the first site's.
- **A post is answered in place.** The page is updated to match the response, leaving unchanged nodes alone, so scroll position, focus and other forms' input survive. A post waits for the answer to the one before it, so the page never ends on the older of two answers; until it is sent, the browser asks before the page is left. Sign out waits for nothing: the browser submits it, and no answer that arrives later brings a staff page back. While a confirmation is open, the page under it does not change. A notice that repeats the last one is written again, so a screen reader announces it, and a disclosure the reader opened stays open. A response that is missing or not a page of the running release reloads the page after two seconds and shows nothing of it. Without scripts, the Updates page reloads every two seconds during an update run.
- **Every action has one response: its page, with one notice** rendered by the layout, saying what was done or what is wrong. No page renders a notice of its own or a second line about the same action, and no action navigates away without one: once the session has ended, the response is the sign-in page, which says that the action was not done. The notice never moves the page and disappears after 15 seconds, except on a page for a user not signed in, where it stays. Sign-in source tests run during a save and a certificate's checks are part of the notice; a save that found a misconfigured source is stored and reported as a problem. A change that waits for the root job is reported once, and again only if the root job rejects it. What must remain until read is inside the page: a Verify report, an integrity check's findings, and that no NDA text is published. A message with no page to appear on (access not allowed, no such visit, restart in progress) is a page of its own.
- **The list of pages opens with the current page's entry in view,** also in a window too short for the whole list.
- **A control that gets the focus is in view,** not behind the Save bar or the box that asks to confirm a change, also on a phone.

**Staff pages, how they are written:**

- **A notice is a sentence in the form other software uses:** Successfully and the verb and object; Failed to, the verb and object, a colon, and the reason. A rejection of input names the field as its label does and says what to enter. A second sentence only says what happens next or what to do. Several results get a line each. The same message uses the same words everywhere, and an action that did not do what was asked is a problem, never a success.
- **Text on a staff page stays on one line.** Column headings, cells, list terms, tags and tree lines never wrap; a wide table scrolls. Labels and buttons are written short. Help text is one sentence per line, written to fit a window 1,366 pixels wide: about 60 characters in a half-width card, 95 under a form, 135 across a full-width card. Only text the page does not write may wrap: a name, a company or a purpose wraps between its words before its table scrolls, and an address or other text without a space breaks where it must, so that nothing reaches out of its card. The lists of components are the exception: they keep their three columns in every window, and their cells wrap.
- **The staff pages are written the way an administrator's product is written (must):** plain, impersonal, present tense, with no first person, no figures of speech, and no account of how something came to be. The guest tablet's messages, the root job's responses and the messages the service sends follow the same rules. A page opens with one sentence that says what it configures. A label is the setting's name in the term other products use, with its limit in the help text; an optional one says (optional); a default reads Default: n. Named items a section explains are a two-column table. A list of three or more has a comma before the last item. A button is a verb and its object. The product is called by its name, the computer is the server, the process is the service. A warning says what is at risk and what to do.
- **The TLS Certificate page uses established PKI terminology** (Subject, Subject Alternative Names, Issuer, Validity Period, Public Key, Signature Algorithm, Certificate Chain, OCSP Stapling). A key is a private key or a public key.
- **The staff pages use one set of terms and two date formats.**
  - Terms: guest; kiosk, and its hardware the device; expected guest; the guest's host; the visit log; two-factor authentication with a verification code; theme; check-in and check-out as nouns, check in and check out as verbs; U.S. person.
  - A visit's status is On site, Checked out, Closed by staff or Closed by system, from one function for every page and the export; an expected guest shows as Expected.
  - Page titles, navigation entries and section headings in title case; everything else in sentence case. A count says guest or guests to match the number. Numbers have thousands separators; a size is whole KB below 1 MB, then MB with one decimal.
  - A date reads `Dec 13, 2026`, in the site's time zone, and a timestamp `Dec 13, 2026, 12:37:02 AM`, in the reader's, with no zone named; one layout each on every staff page.
  - The guest's own page keeps its own wording.

**Theme and branding:**

- **The stylesheets contain no color values.** Every color, corner radius and shadow is a custom property of the theme, which the server writes in front of the stylesheet it serves.
  - A theme is an ink, accent and surface color for light mode and for dark mode, a corner radius, and an icon drawing style.
  - Derived colors are mixed to a target contrast ratio: muted text 4.5 against every background it appears on, a field border 3, the red, green and amber state colors 4.5 against the surface and their own tint, and accent used as text 4.5. Text on a filled button is white or near-black, whichever contrasts more, and black where neither reaches 4.5. A palette is rejected if its ink has a contrast under 4.5 against its surface, or its accent under 3.
  - The mode (light, dark, or follow the device), a setting no theme changes, selects the palette; a printed staff page uses the light one in every mode. A new installation uses the first built-in theme in light mode. Pages for users not signed in and the enrollment page ignore the palette and use the application's own colors, with the chosen mode and corner radius.
- **Icons come from one library,** `web/icons/desk.svg`, written inline by the template function `icon` in the theme's colors and hidden from screen readers.
- **The application is named Belvedere, and the Go code defines the user-facing name once,** in `internal/brand`. What an installed kiosk depends on keeps its own names: the binary `visitor`, its account, paths, settings and backup files.
- **The application's logo and mark are shown exactly as drawn,** with no theme styling, in a light or dark drawing chosen by the mode. The guest's page shows the organization's logo and none of the application's; the attention page shows neither. `docs/brand/` and `docs/icons/` describe the files.

## Guest flow

The kiosk page is one HTML document holding all six screens. A typed check-in moves through four of them with no network request between them and sends the whole visit in one request at the end. A check-in should take under 60 seconds, not counting the time spent reading the NDA.

1. **Welcome.** Check in and Check out, under the organization's logo and welcome message. Every screen shows the chosen background.
2. **About you.** Full name, company (optional), email (optional), who you are visiting, purpose of visit, and US person status. The keyboard's Next leads to the next field. The form refuses an email address the server would, so the rejection does not come after the agreement. An expected guest taps I am expected instead of typing.
3. **Agreement.** The current NDA text under its heading, the guest's name and company, and one I agree button, enabled once the end of the text, the space under its last line, has been displayed; until then a line beside the name says to scroll to the end.
4. **Done.** A thank-you that names the host. Returns to Welcome after 10 seconds, or at once when the guest taps the button Done.

Kiosk behavior (**must**):

- **Idle reset.** A screen holding entered data returns to Welcome after 60 seconds without a touch or a scroll; the Agreement screen allows 5 minutes.
- **Double taps.** A screen takes no tap in its first third of a second, so the second half of a double tap does not press what has come under the finger, such as I agree after Continue.
- **Staying current.** The page polls `/healthz`. Idle on Welcome, it reloads when the server's build, appearance or NDA text differs from the page's, and when the page is an hour old. Partway through a check-in, a new NDA text is loaded in place and the guest keeps what they typed; a guest on Agreement is told and reads it to its end again. A new text appears within 30 seconds. A page whose check-in the running release cannot read, as after a rollback, reloads.
- **Suggested names.** Who you are visiting is suggested from a `datalist` in the page, filtered by the browser without script or request: the site's people (members of the directory groups selected for the site, plus its assigned Hosts), by display name only, at most 1,000. The record stores the field's text, selected or typed.
- **I am expected** lists the site's expected guests for today by first name and last initial, with the search box of the check-out list. Where names read alike, each also shows the guest's company. A tap fills in that guest's name, company, host and purpose; the guest then answers the US person question and agrees. If the host already answered it, the tap leads directly to the agreement. The tablet learns only that an answer exists, never the answer. Anyone in the lobby can tap a name and see those four fields.
- **Before the kiosk page.** Until an NDA text is published, `GET /` shows an enrolled tablet a neutral "this kiosk needs attention" page in the installation's theme, which checks again every minute. A device not enrolled gets the enrollment page, which renews the cookie of a browser that still holds a tablet's key ("Kiosk trust").
- **One window.** Every screen fits a landscape tablet's browser-tab viewport of about 1,280 by 620 pixels; only the agreement text, a list of names longer than the window, and the form under a notice scroll.
- **A notice** (a rejected field, a request that failed, a new agreement text) has a row of its own above the screen. It covers nothing, and the on-screen keyboard does not cover it.
- **Wording** is warm and direct, without legal boilerplate outside the NDA itself.

### Check in

The kiosk generates the visit id with `crypto.randomUUID()` and sends the visit as `PUT /api/visits/{id}`. The id is the visit's key, so the request is idempotent: a retry finds the visit stored, receives the same body with status 200 (the first received 201), and changes nothing. The response holds only data the request sent, so another visit's id reveals nothing.

The request carries the SHA-256 of the NDA text the guest was shown. The server rejects any but the current text's, and the kiosk then loads the new text, so no one agrees to a replaced text.

Tapping I agree is the acceptance. The check-in event records the NDA version, the server's time, the site, the kiosk, and a digest of the visit's details, which commits the record to the name and company exactly as the Agreement screen displayed them. The record view states it in one plain sentence.

### Check out

Check-out takes two taps and under five seconds.

- The list shows the site's open visits for today, most recent first, by first name and last initial. Where names read alike, each also shows its check-in time. Over 12 visits, a search box filters the list by the first word typed, with or without its accents, so a guest who types a full name finds the entry. It never shows a company, a host or a full last name. Anyone in the lobby can check out any visit open today.
- Tapping a name checks the visit out at once. The Done screen offers Undo for 5 seconds, or until the guest leaves it; the server accepts the undo only from the same kiosk within 15 seconds, as a `check_out_undone` event. The same check-out or undo again within that time, as a browser sends it whose connection broke before the answer, is accepted and changes nothing. The screen cannot be left while the undo is pending, and an undo that the service does not answer is displayed as unconfirmed, with where to look, never as failed.
- A Host or an Administrator can close an open visit from the staff pages, as a `staff_check_out` event; who did it is in the service's log.
- The service closes a visit with an `auto_close` event if it is still open at midnight in its site's time zone, or when its site is removed. Neither close is ever shown as a guest's check-out.

### Expected guests

A Host enters a guest before the visit: site, day, name, company, the person visited, purpose, and, if known, the guest's email address and US person answer. Nothing is sent to the guest.

- An expected guest is not part of the record or the chain; until used, it can be deleted.
- **The person visited** is chosen from the site's people: the form lists at most 20 whose name, user principal name or email address contains the Host field's text, each with that address so that namesakes can be told apart, and after Find host the page says how many it lists. The entry stores the person as they were then; the record stores only the name.
  - A user principal name or an email address typed in full selects its person, too. A name or an address that two of the site's people share is rejected until one is selected, unless one of them has no address and is listed by the name alone. Text that matches none of them is stored as a free-text name, or rejected if it contains an `@`, as that of a person of another site would, because the tablet shows the host as it is stored.
- **At check-in.** The check-in names the expected guest it came from, and the server deletes that row in the transaction that stores the visit. An unused row is deleted after midnight of its day in its site's time zone.
- If the guest enters at the tablet the same person the entry holds, that transaction also stores the person, and the user who entered the guest, in `visit_person`. This row serves the arrival notification, is not part of the record or its chain, and is deleted after one day.
- **The US person answer and the email address.** A check-in that names an entry and sends no answer, or no email address, takes it from the entry, read in the transaction that stores the visit, and only when the check-in's name matches the entry's name. With no answer available, the server rejects the check-in and the tablet asks the guest. What the guest gives belongs to the visit. No kiosk route returns the entry's address, so the tablet's email field stays empty.
- **The notification.** The person visited is notified at once that a guest is scheduled, through each enabled channel that can reach them ("Notifications"). The entry records each channel's notification as pending until it is sent.

## The record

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

What the chain proves: a change to any row is detected unless every later hash is recomputed, which an attacker with write access to the database file can do. So the chain head (the last sequence number and its `row_hash`) is recorded where the service cannot later rewrite it: the scheduler logs it at every start and once a day, the Verify page displays it, and every printed visit record includes its own row hashes. Verify accepts a recorded head as optional input and reports whether the chain contains it. A head the chain lacks is kept in the settings and checked by every later Verify, the one at startup included, until a head the chain contains is entered; a reset drops it. With log forwarding ("Auditing"), that line is also recorded outside the container.

**Canonical serialization.** Hashes are computed over one exact byte format, so any future implementation can verify old records: the ASCII prefix `v1`, then each field in the column order documented in `internal/visit`, each written as its UTF-8 byte length in decimal, a colon, and the bytes. Integers are decimal text, times are RFC 3339 UTC to the second, booleans are `0` or `1`, raw bytes are lowercase hex, and a null has length `-1` and no bytes. Golden test vectors for the format are committed and never change.

**The visit record.** The staff view renders a print-styled page per visit: the exact NDA text of its version, the visitor's details, the acceptance statement, the time, site and kiosk, and the record's hashes. Printing it to PDF from the browser produces the file copy. There is no PDF library.

## Interface specification

The routes, settings and limits are the contract: changing one requires an entry in `docs/DECISIONS.md`.

### Routes

Routes open to a tablet and to any client on the network:

| Method and path | Caller | Purpose |
| --- | --- | --- |
| `GET /` | Kiosk | The kiosk page, the attention page, or the enrollment page |
| `POST /enroll` | Kiosk | One-time code for the kiosk cookie; submits the browser's public key |
| `POST /enroll/key` | Kiosk | A signature made with that key for a new kiosk cookie |
| `PUT /api/visits/{id}` | Kiosk | Check-in |
| `GET /api/visits/open` | Kiosk | Today's open visits at this site: id, first name, last initial, and the check-in time of those that read alike |
| `POST /api/visits/{id}/checkout`, `.../checkout/undo` | Kiosk | Check-out, and its undo |
| `GET /api/expected`, `GET /api/expected/{id}` | Kiosk | Today's expected guests (id, first name, last initial, and the company of those that read alike); one guest's name, company, host, purpose, and whether the US person answer exists |
| `GET /static/{version}/{file}` | Any | Embedded assets, immutable |
| `GET /look/{look}/{file}` | Any | A stylesheet preceded by the theme's rules, immutable under the look's name |
| `GET /media/{file}` | Any | An uploaded logo or background, named by its content, immutable |
| `GET /healthz` | Any | Status, build version, digest of the NDA text, alerts |
| `/admin/login`, `/admin/login/oidc`, `/admin/callback`, `/admin/logout` | Any | Sign-in with a password or through Entra ID, and sign-out |
| `/admin/setup` | Any | Exchange of a setup code for the password of `admin` |

The staff routes are one table, `routes` in `internal/admin`, and each route names the role it requires: Staff (a Host or an Administrator) or Admin. A Host gets responses only for their assigned sites: a visit or an expected guest at another site returns not found. A test checks the table against a second table of what each role must get, and fails for any route without a decision.

The Dashboard, Account, Visits and Expected pages are for Staff; every other page is for an Administrator only.

| Page | What it does |
| --- | --- |
| Dashboard | Today's activity at the user's sites: three numbers, the guests on site or still expected, and, for a user with several sites, the numbers of each. For an Administrator, the setup checklist until done or dismissed |
| Account | The user's own local password, and the second factor of a password account |
| Visits | Search, the visit record, closing an open visit, CSV export of a date range |
| Expected | Expected guests: list, add, remove |
| Agreements | View and publish the NDA text; its heading on the tablet |
| Kiosks | Enroll and revoke tablets |
| Visit Log Integrity | The chain head, and Verify. Labeled Integrity in the navigation |
| Backups | "Backups, restore and reset" |
| Users | Accounts, roles, a Host's sites, second factor reset, local accounts; Sync directories while a directory is a source. An Administrator cannot change their own role or disable themselves |
| Authentication | Entra ID and Active Directory, each with its two groups; each site's name-suggestion group; Sync directories |
| Microsoft 365 | The single registration ("Microsoft 365"), its certificate, Test connection, the Teams app, and the admin center setup steps |
| Notifications | Email delivery, addresses, a test message ("Email") and the addresses that the mail server refused; Teams notification and a test to the user's own Teams ("Notifications") |
| Auditing | Log forwarding, with a test message and the certificate the collector may require, and the SharePoint visitor log, each with its settings and state ("Auditing") |
| Sites | Add, edit (name, time zone, front desk email address) and remove sites. Adding rejects an existing code |
| Settings | Organization name, public address, how long guests' details and the logs are kept |
| Appearance | Mode, theme, welcome message, background and logos, each saved separately |
| Web Server | TLS versions, key exchange groups, cipher suites, HTTP/3, compression, the names it answers to |
| TLS Certificate | The active certificate beside how it is renewed (Let's Encrypt or by hand) and any pending CSR; then one way at a time to replace it: Let's Encrypt, import as PEM, DER or PKCS #12, a private key and CSR generated here, or self-signed |
| Updates | The running release, the last update run and its output, the schedule, the components, Update now, Check for updates |
| Database | Properties, tuning, maintenance (check, checkpoint, optimize, compact), restart |
| Service Log | The service's log, newest first, by date, level and text: the last two weeks, without the staff pages' own refreshes, until the reader chooses otherwise. A download of every matching line |

### Configuration

An Administrator sets these on the staff pages. Each is stored in the database, so a backup includes it, a restore brings it back, and a reset keeps it.

| Setting | Page | Meaning |
| --- | --- | --- |
| Sites | Sites | Each site's code (used by the record, never changes), name, and time zone (when its day begins and ends). Backups run on the first site's clock. A site with a registered tablet cannot be removed. A removed site's visits are kept, and its name-suggestion groups on the Authentication page are deleted; a site that is added starts without any. Sign-in settings that were rejected at startup keep theirs until that page is saved. |
| Organization | Settings | The name on the Welcome screen and the staff pages. |
| Public address | Settings | The HTTPS origin staff and tablets use. Sign in with Microsoft is offered only once it is set. |
| Retention period | Settings | Days a visitor's details are kept: two years on a new installation. While unset, nothing is purged and Administrator pages say so. |
| Look | Appearance | The mode and the theme. |
| Welcome message | Appearance | The line below the logo on Welcome; none if unset. |
| Agreement heading | Agreements | Above the NDA text; default Our confidentiality agreement. Not part of an NDA version. |
| Background | Appearance | None, a solid color, or the uploaded picture or video; uploading selects it. |

Six more settings concern this container, not the record, so they are not stored in the database and a restore leaves them unchanged:

| Setting | Page | Meaning |
| --- | --- | --- |
| Web server | Web Server | Values from fixed lists, those the installed Caddy lacks disabled, and those the selected post-quantum mode refuses disabled while it is selected. Defaults: TLS 1.3 only; post-quantum key exchange preferred (X25519 with ML-KEM-768, X25519, NIST P-256, NIST P-384); FIPS 140-3 mode off; HTTP/3 off; port 80 redirects to HTTPS; Caddy's own timeouts; Zstandard and gzip; every name answered. FIPS mode needs a Caddy built with a Go Cryptographic Module that has a FIPS 140-3 certificate; platform coverage stays the operator's attestation. |
| Certificate | TLS Certificate | The served certificate, key and chain; or Let's Encrypt: hostname, contact, key type (ECDSA P-256, or RSA 3,072), accepted subscriber agreement, renewal on or paused. |
| Update schedule | Updates | Automatic or not, days, after which hour, maximum random delay (none, 15 or 30 minutes, 1 or 2 hours). Default: every day after 02:00, up to 30 minutes. |
| Log retention period | Settings | Days the service log and the update run's log are kept: 90 on a new installation, two years on one first set up with a release that had no such setting. |
| Database tuning | Database | A file next to the database, read when it is opened. |
| Logo and background | Appearance | Files in `media/` of the data directory, not in a backup. |

For the first four, the service writes a request into `system/` of the data directory and the root job applies it within seconds (or after an update run in progress), or rejects it with a reason ("Host and process"). The backup settings, the sign-in sources, the Microsoft 365 registration, the email settings and the auditing settings are each a separate file in the data directory, because they hold secrets or name what this container connects to; no snapshot contains them ("Host and process").

Only root writes the web server configuration, the certificate and its key, the update run schedule, and the repository the kiosk follows (with a deploy key if it is private). No page touches the repository or its key.

Provisioning can supply `/etc/visitor/visitor.env`:

- One `KEY=value` per line, read literally and never executed as shell.
- At startup, each of `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS` applies only to a setting that has never been set, even if an Administrator later clears it. The retention period that a new installation starts with does not count as set. A value that cannot be applied is logged and blocks nothing.
- The first site's time zone becomes the container's. Without a supplied certificate, the address's host name goes into the generated one.

Paths are not settings: the socket is `/run/visitor/visitor.sock` and the data directory is `/var/lib/visitor/`.

### Limits

| Input | Limit |
| --- | --- |
| Request body | 64 KB |
| Sites | 50; a code of 2 to 8 capital letters or digits; a name of 60 characters |
| Organization's name | 60 characters |
| Welcome message | 200 characters |
| Agreement heading | 80 characters |
| Agreement text | Within the request body. Line feeds, tabs and every visible character, a non-breaking space included; no other control character, no format character such as a zero-width space or a bidirectional control, and no line or paragraph separator. The notice names the line of the first such character |
| Retention period | 1 to 36,500 days |
| Log retention period | 30 to 3,650 days |
| Visits purged in one run | 500; the following minutes take the rest |
| Restore upload | 64 MB, on that route only, which also sets its own read deadline |
| Certificate upload | 1 MB, on the two routes that import a certificate; 8 files of 256 KB each; 32 certificates |
| Logo | 1 MB; a PNG, an SVG or a GIF |
| Background | A PNG or JPEG of 8 MB; a GIF, MP4 or WebM of 64 MB, on its own route, which also sets its own read deadline; a picture of 8,192 pixels per side |
| Names the web server answers to | 16, each a host name or an IPv4 address |
| Visit id | A well-formed version 4 UUID |
| Name, company, host | 1 to 100 characters (company may be empty) |
| Email | Up to 254 characters, optional, syntax checked |
| Purpose | 1 to 200 characters |
| Check-ins | 10 per minute per kiosk |
| Enrollment attempts | 5 per 10 minutes per source address (the address Caddy reports) |
| One-time enrollment code | 8 characters from `crypto/rand.Text`'s alphabet (40 bits), single use, valid for 10 minutes |
| A challenge for a tablet's key | Valid for 1 minute, and only until the service restarts |
| A local account's password | 12 to 128 characters, any characters, no character-class rules |
| Setup code | 16 characters from `crypto/rand.Text`'s alphabet (80 bits), single use, valid for 10 minutes, attempts not limited |
| Sign-in attempts | Within 10 minutes: 5 per name and 20 per source address. The 20 count password sign-ins and the Entra ID sign-ins whose code is redeemed together. An Active Directory user has 5 in total, across both of their sign-in names. The Account page allows 5 checks of the current password or of a verification code per account in 10 minutes |
| Keys a rate limit counts | 1,024 at one time, in each of the limits on check-ins, on enrollment attempts, on sign-in attempts per source address, and on the Account page's checks. While a limit counts that many kiosks, source addresses or accounts with an attempt inside its window, an attempt under a new key is refused like one over the limit. The limit on sign-in attempts per name counts 40,960: every name that the source addresses of one window can try within their own limit, so it is never full |
| A second factor's code | 6 digits, 30 seconds, one step early or late accepted, each code usable once |
| A kiosk's label | 1 to 50 characters |
| Visits | 500 rows on the page; the export has no limit |
| Service log | 500 lines on the page, with at most 300 characters of a message or a field; the download has no limit |
| Users | 100 rows on the page; a search finds the others |
| Dashboard | 50 rows per kind; the remainder is shown as a count |
| Names a tablet suggests | 1,000 per site. A group in either directory with more members is not read, and neither are a site's two groups if together they have more; `directory_failed` reports this |
| A directory connection | 16 MiB read from the server; a sync that needs more fails, and `directory_failed` reports it |
| Expected guests | The same limits as a visit for name, company, email, the name of the person visited, and purpose; a date from today to 90 days ahead; the US person question answered Yes or No, or left for the guest to answer |
| Notifications | Sent within an hour of the event, or not at all; 20 seconds for one message, the token included; a server's request to wait is kept for at most 15 minutes, and for 5 when it names no time; an email that waits for its recipient's mailbox is tried again after 5 minutes; the person selected for a guest is stored with the visit for 24 hours; a person Teams rejected, or an address the mail server refused, is tracked for a week, at most 200 of each |
| Forwarding the log | Each line within a second; reconnection attempts at most 30 seconds apart; a connection that the collector closes within five seconds of accepting it counts as a failed attempt; `syslog_failed` after five minutes; three seconds at shutdown to send the last lines; a message of at most 8,192 bytes |
| The visitor log | Within a minute of a change to a visit; in one run, at most 200 changes to visits, and no further visit begun after 20 seconds, the rest in the next minute; 20 seconds for one visit, the token included; a site address of 400 characters and a list name of 255 |
| A message | HTML under 80 KB; an embedded logo of at most 200 KB, PNG or GIF; 20 seconds to send by SMTP; through Microsoft 365, 15 seconds per call and 15 for a token request |
| An SMTP session | 64 KB read from the server, the TLS handshake included; a page shows the first line of the server's response, at most 300 characters |

## Security requirements

The kiosk is an untrusted device in a public lobby: it can add records and close today's visits, and nothing else. Every requirement below is a **must**.

### Network

- Inbound: TCP 443 and TCP 80 only, plus UDP 443 if an Administrator turned on HTTP/3. No other process in the container listens on a port, except the ACME client on the loopback address while it orders a certificate by HTTP-01. There is no SSH server (an operator enters from the Proxmox host); one, if ever added, is reachable only from the Management VLAN.
- The tablet network reaches the container on TCP 443, plus what MDM and OS updates need, and nothing else internal.
- Outbound traffic goes only to:
  - the package repositories;
  - GitHub, over HTTPS for a read-only fetch, or over SSH with a deploy key for a private copy of the repository;
  - Go's module proxy (`proxy.golang.org`, which redirects large downloads to `storage.googleapis.com`, or the one in `/etc/visitor/goproxy`) and Go's checksum database (`sum.golang.org`), over HTTPS;
  - with Microsoft 365 set up, the sign-in and Microsoft Graph endpoints of the registration's cloud;
  - with Active Directory on, the domain controllers on TCP 636, or TCP 389 if plain LDAP was chosen;
  - with SMTP email, the SMTP server (one host, the configured port);
  - with log forwarding, the syslog collector (one host, the configured port, TCP or UDP);
  - with a backup destination, that host on TCP 22 or 445;
  - with Let's Encrypt, its ACME endpoints over HTTPS; for DNS-01, the DNS provider (RFC 2136: the validation zone's name server on TCP and UDP 53; another provider: its API over HTTPS) and the resolvers root configured, for the preflight's queries. For HTTP-01, the CA connects to port 80, which Caddy already serves.

### Kiosk trust

- An Administrator enrolls a tablet with a one-time code, entered once on the device. Revocation is immediate.
- Enrollment sets a random 260-bit token in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`; the server stores only its hash. Every `GET /` from an enrolled kiosk sets the cookie again (Chrome keeps no cookie longer than 400 days).
- **The browser stores its enrollment twice, in the cookie and in a key,** because a browser can lose a cookie alone. An unenrolled device generates a non-exportable Ed25519 key pair with the Web Crypto API and stores it in IndexedDB. The public key is sent with the enrollment code and stored on the kiosk's row in the transaction that redeems the code.
- **A signature restores the cookie.** The unenrolled page carries a challenge: an expiry one minute ahead and an HMAC of it that only the running service can compute. A browser with a key signs it and sends the public key, the signature and the challenge to `POST /enroll/key`:
  - key of an enrolled kiosk: a new token is set, invalidating the previous one, and the kiosk page opens;
  - key of no kiosk: 404, and the browser replaces its key;
  - key of a kiosk whose site is not configured (as after restoring a snapshot from before the site existed): 409 and no cookie;
  - after a 409 or any other failure the browser keeps its key and retries every minute unless someone is typing a code.
- **Revoke invalidates a kiosk's key and token;** a reset invalidates every key; a restore keeps the keys of the tablets it keeps. Clearing a tablet's cookies does not remove its access.
- Kiosk routes are write-only, except the check-out list, today's expected guests and the suggested names. They return no closed visit, no visit of another day or site, and no visit field beyond the four of the check-out list; for an expected guest, the four fields the host entered and whether the US person question was answered, never the answer; for staff, a display name only.

### Staff access

- **Two roles.** An Administrator has access to everything, at every site. A Host has access to the visits, the export and the expected guests of their assigned sites, can close an open visit there, and nothing else. Every route declares the role it requires.
- **Three sign-in sources:** Entra ID, Active Directory and local accounts. An Administrator turns the first two on and off on one page. Local accounts are always available, so no setting can lock everyone out.
- **The role comes from the source, at every sign-in and every sync:** for a directory, membership (nested included) of one of two groups, both groups giving Administrator and neither a refusal; for a local account, what an Administrator sets, which applies to its sessions at once. A directory session keeps the role its own sign-in gave; a sync changes no open session, and the Users page shows the role a directory stated last.
- **An Administrator assigns a Host's sites in the app,** one person at a time; a Host with no site sees no visits. A person can be assigned once the app knows them: a local account when created, a member of a sign-in group after the directory sync, anyone else after their first sign-in.
- **The Staff Sign-in page** takes the name, the password and the second-factor code in one form. A name is looked up among the local accounts first and in Active Directory second, so a directory outage never blocks a local account and a local password is never sent to the directory.

One account for each person:

- **A person has one account, whichever source they sign in through.** An account stores at most one permanent identifier per directory (`objectGUID` in Active Directory, the object ID in Entra ID); sign-in and sync find the account by it.
- **An identifier the database does not know** (new, or removed by a sync and listed again) is attached by the first rule that applies:
  1. To the account with the same Active Directory security identifier (SID): `objectSid`, or the `onprem_sid` claim for an Entra ID account synchronized from Active Directory.
  2. To the one person with the same user principal name.
  3. To the one person whose user principal name or email address in the other directory is this account's email address, or whose email address there is this account's user principal name.
  4. Otherwise to a new account.
- A directory's list states each account's user principal name and address, so a value the list drops stops linking. A sign-in that provides no value keeps the stored one.
- **A user principal name or an address links two accounts only if it is one account's on each side:** not if two accounts of the other directory have it, not if it is a user principal name a second account of the same directory has, not if it is an address a second account of the same directory has as address or user principal name.
- **Never linked:** by display name; two identifiers from the same directory; two different SIDs, even if all else matches; a local account with any other.
- **A merge.** When a sign-in or a sync shows two accounts are one person, they merge. Kept: the one that has signed in, else (both or neither) the older. It gets the sites of both, and keeps its own second factor and email address, taking the other's where it has none. If either was disabled, the result is disabled. The role is not copied (the next sign-in or sync sets it). The other account's sessions end.
- **SIDs correct a link a name made.** Once a SID is known for each of an account's two identifiers and the two differ, the Entra ID identifier is removed and matched again as unknown. Only the first SID provided for an identifier counts; a later change unlinks nothing. Nothing else, and no page, separates linked accounts. No code reads `user_identity.unlinked`.
- **After the correction** the account keeps the Active Directory identifier, the sites and the second factor. The Entra ID identifier gets its own account with no sites; its Entra ID sessions end, and a sign-in under way gets no session for the account it left.
- **A row's `user.source` and `user.subject` are those of an identity it has;** a row that loses the identity it was created with takes those of a remaining one. An older binary after a rollback finds people by these two columns; the extra row it creates for a second identity has no identity, stays for an Administrator to disable, and is taken by its account at the next sign-in if no other row has it.

Entra ID:

- Entra ID uses the installation's single Microsoft 365 app registration, and is off while that is not set up, whatever the Authentication page says.
- Sign-in uses the OIDC authorization code flow with PKCE against the registration's tenant, validating state, issuer, audience, nonce and signature; the code is redeemed with the registration's certificate; scopes `openid profile` only.
- A person is identified by the `oid` claim; a token without it is refused. An account stored under the subject claim is found by it at the next sign-in and stored under the object ID from then on; a sync never makes that link by user principal name, so such a person may be listed twice until then.
- The two groups are identified by object ID; one Microsoft Graph call after validation returns which of them the person belongs to, at any depth. Conditional Access enforces multi-factor authentication, not the app.
- The name is the `name` claim, else the sign-in name. The user principal name is `upn` if the registration adds it, else `preferred_username`. A registration that adds the optional `onprem_sid` to ID tokens gets exact linking to Active Directory, even where the directories name a person differently.
- The directory sync lists Entra ID too: the members of the two groups and of each site's suggestion group, nested included, by display name with user principal name and email address, in pages of 999. It does not read whether an account is disabled.
- A group the tenant does not have (Graph 404) is skipped as a missing Active Directory group is. A missing permission (403) ends the Entra ID sync for that run.
- Sign out ends the session with the application, not the one with Microsoft. It also sets a `__Host-` cookie, as does the refusal of an Entra ID account that has no role or is disabled. While the browser has the cookie, a sign-in asks Microsoft for its choice of accounts (`prompt=select_account`). The next completed Entra ID sign-in removes the cookie. A session that ends by itself sets none.

Active Directory:

- LDAPS on TCP 636 by default, TLS 1.2 or newer, the certificate checked against a CA certificate an Administrator pasted; the check cannot be turned off; no StartTLS. A page holding a pasted CA certificate (Authentication, Notifications, Auditing) shows its expiry, and a save checks it only when the saved settings connect with it.
- Plain LDAP on TCP 389 may be chosen for a directory that offers nothing else; names and passwords then cross unencrypted, and the page warns while it is in effect.
- An optional secondary server shares port, connection type and CA certificate. Sign-in and sync use whichever responds, the last responder first (in memory only). A server that rejects the read-only account ends the attempt. A sign-in fails over silently; a sync tests each server, and `directory_failed` stays raised until a sync reaches both.
- The stored bind password **must** go only to servers it was entered for. A save that adds a hostname without the password is refused, or deletes the password while Active Directory is off.
- Every directory call has a five second timeout. A failure is reported by kind, never by its text.
- People are searched for under one search base only, wherever the groups are.
- The app binds as the read-only account, finds exactly one enabled user whose `sAMAccountName` or `userPrincipalName` equals the typed name (escaped for the filter), then binds as that user with the typed password. An empty password is refused before any bind: a directory treats it as an anonymous bind and returns success.
- Failed sign-ins of a directory user are counted per person (the person is found before the password is sent), after the count per typed name.
- The two groups are identified by distinguished name, and membership is queried with the matching rule that follows nested groups (**verify**: `1.2.840.113556.1.4.1941` against Active Directory itself; the lab's stand-in directory implements the rule in its own code).

The directory sync:

- The read-only account runs it daily, on every save of the Authentication page, and on Sync directories (a form of its own, saving no other field).
- One sync runs at a time. The settings of a save are in force at once; its sync waits for one in progress and then runs, even if its page is left meanwhile, so the lists follow the settings saved last. Sync directories is refused while one is in progress, and the daily sync counts it as its own.
- A sync, like a sign-in, reads the enabled members of the two groups and of each site's suggestion group, nested included, by `displayName`, with `userPrincipalName`, `mail` and `objectSid`.
- The people of the two groups appear on the Users page with their group's role; a person who has signed in gets the listed role too. A person who never signed in and is no longer listed is removed, unless an Administrator disabled the account.
- A failed sync keeps the lists unchanged and raises `directory_failed`, naming the directory. A sync that the service's stop cuts off neither raises nor clears it. One directory's failure does not stop the other's sync or sign-in.
- A site keeps its current people while either of its groups could not be read, and gets the people of both once both are read. A person both directories list with the same user principal name, or whose two entries are identities of one account, appears once, with the details of each; an email address alone never makes two people one. A site without a group, and every site while both directories are off, has only its assigned Hosts.
- **A group that does not exist is skipped.** A sync reads each group's own entry first, by distinguished name. A group without one (deleted, renamed or moved), or with more than 1,000 members, is skipped: nothing it lists changes, other groups are still read, `directory_failed` is raised, and the response names the group. While either sign-in group is skipped, no account of that directory is added, changed or removed.
- **A person's address.** A directory user's email address comes from the directory: a sync sets it and removes it once no directory lists one, a sign-in that returns none keeps it, and no page changes it. A local account's address is what an Administrator enters on the Users page. Addresses appear only on staff pages; a tablet receives only the names of a site's people.

Local accounts:

- A password is stored as its PBKDF2-HMAC-SHA256 hash, 600,000 iterations, a 16-byte random salt, using `crypto/pbkdf2`. A wrong name costs the same work and gets the same response as a wrong password; with Active Directory on, it then goes to the directory.
- **The first account (must).** At startup, a database with no users gets the local Administrator `admin` with a random password that is stored only as its hash and shown to nobody. The service gives no account a password that is known in advance. While any Administrator has a password its user did not choose, `/healthz` includes `default_password` and every Administrator page warns; an account with an assigned password reaches only one page until it sets its own.
- The last enabled local Administrator cannot be disabled, demoted or removed. An Administrator cannot change their own role or disable their own account; another Administrator can.
- **The setup code (must).** `visitor system setup`, run by root in the container, prints a setup code and ends every earlier one. `/admin/setup` exchanges it, once and within 10 minutes, for a password that the user chooses and a session: `admin` is then an enabled Administrator with that password and no second factor, and its earlier sessions have ended. First setup and the recovery of a lost password or second factor are this same exchange. Issuing a code changes no account.
  - Of several attempts with one code, one succeeds. Once a newer code was used, nothing that began before undoes it: no attempt with an older one, no sign-in with the earlier password, and, in a session that it ended, no change of a password or a second factor, no restore and no reset.
  - The code appears only in that command's output: in no log, argument or URL, and not in the output of provisioning or of an update run. What is stored is its SHA-256, by root in `/var/lib/visitor-update/setup.json` and, once it was used, by the service in the database, whose replacement by a restore or a reset keeps it used.
  - A file `reset-admin` in the data directory, by which v0.33.0 and earlier gave `admin` a known password at the next start, is deleted, and the log names the command instead: after a rollback, such a release would still act on the file.

The second factor:

- A time-based one-time password (RFC 6238, SHA-1, six digits, thirty seconds), with the standard library. Each code is accepted only once.
- It is offered to every session that signed in with a password (local or Active Directory), and required only if an Administrator turns on the setting; then such a session without one is restricted to its account page until it has one. A session through Entra ID typed no password here and is neither offered nor required one, also for a person in both directories.
- Enrollment shows the key as a QR code and as text, and is completed by a code from it plus the account's password: a local account's own, or an Active Directory account's sign-in name and password, which the directory checks as at sign-in and which must return the same person. Turning it off requires a code. An Administrator can clear any account's second factor, their own included.
- The Account page checks a new password's length and confirmation before the current password or a code, so such a rejection uses up none of the page's checks.

Sessions and the log:

- Sessions are stored server-side by the hash of the session id, expire after 30 minutes idle and 8 hours absolute, and are carried in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`. A session dated more than a minute ahead of the clock is none.
- A page's own refresh request (marked by the browser in `Sec-Fetch-Dest`, which no script can set) is served but is not session activity, so an open page signs out after 30 minutes idle. Its line in the log has `"refresh":true`, unless the answer is an error or a redirect.
- A session holds the user, the source and, for a directory's person, the role this sign-in gave. Every request rereads the user's sites and disabled flag, and a local account's role. A directory session ends when the user no longer has an account in that directory (as when the SIDs separate the accounts).
- Every staff action and every sign-in, refused ones included, is logged with the user's identity in the request log, which records the route pattern, never the URL. A refused sign-in names an existing account; a name that matches no account is not logged. A rejected form is logged with its reason; a notice quoting a mail server or Microsoft is shown, not logged.
- A download (the export, the service log or a snapshot) that the browser marks cross-site (`Sec-Fetch-Site`) is refused with 403.
- A name from a sign-in source is validated as typed text, within the maximum name length, before use.
- The sign-in settings are files in `auth/` in the data directory ("Host and process"). Settings not intact at startup stop nothing: both directories are off, local accounts sign in, and the Authentication page says why until it is saved.
- A snapshot carries the users' password hashes and second-factor keys wherever it goes.

### Microsoft 365

- **One app registration.** Every call to Microsoft 365 uses one single-tenant app registration in Entra ID, entered on one page: the cloud, the tenant ID and the application ID. No licensed user is required. `docs/MICROSOFT365.md` gives the tenant setup.
- **Three clouds.** Commercial and GCC: `login.microsoftonline.com`, `graph.microsoft.com`, `teams.microsoft.com`. GCC High: `login.microsoftonline.us`, `graph.microsoft.us`, `gov.teams.microsoft.us`. For another cloud an Administrator enters the HTTPS sign-in, Microsoft Graph and (for Teams notifications) Teams endpoints.
- **No client secret (must).** The registration authenticates with a certificate. The service generates the private key (RSA, 3,072 bits) and a self-signed certificate valid for two years, offered for download to upload to the registration. The key is a file in `m365/` in the data directory ("Host and process") and never leaves it: no page, download, snapshot or log line contains it. Each authentication uses a client assertion signed with the key (PS256, the certificate identified by its SHA-256 thumbprint), addressed to the single token endpoint, valid for five minutes and usable once.
- **Certificate renewal without a gap.** The next certificate is created beside the active one as pending; every token request tries it first, and it becomes active when Microsoft issues its first token. An Administrator can discard it. `m365_certificate_expiring` is raised 30 days before the active certificate expires.
- **Least privilege (must).** Sign-in requests only `openid profile`, and the registration needs only the application permissions of the features that are on:
  - Entra ID: `GroupMember.Read.All` and `User.ReadBasic.All`. The visitor log in SharePoint: `Sites.Selected` plus a write grant on the one site that holds the list ("Auditing"). Email: no Microsoft Graph permission ("Email").
  - The page shows each permission's status (granted, missing, not needed), read from the access token, lists a held permission nothing uses as excess, and names any held permission that reaches the whole tenant: `Mail.Send`, `TeamsActivity.Send`, or one that reaches every SharePoint site.
- **The Teams app.** A person is notified through an app of the registration installed for them. The page offers its package, identical each time for the same registration: a manifest that names the registration (also as the app's ID) and requests `TeamsActivity.Send.User` from each user it is installed for, the notification types (a guest is scheduled, a guest has arrived, a test), and two icons. No tab, bot or domain: the app opens and reads nothing. Installing it grants the permission; no token contains it.
- **A notification** is `POST /users/{person}/teamwork/sendActivityNotification` to a person by object ID or user principal name: one declared type, its text values, a text topic that links into the cloud's own Teams, and a preview line. Teams answers 403 for a person without the app and 404 for a person it does not know.
- **Calls.** One client makes every call to Microsoft, sign-in included: a 15 second timeout, no redirects, at most 4 MiB of a response read. The emails and the Teams notifications have a copy of it with connections of their own ("Notifications"). A 4xx response other than 429 is Microsoft's rejection of the request only if it has Microsoft's error code; without one, as from a proxy in between, it is an outage. A token request has 15 seconds in all, whichever certificates it tries, and no caller waits for another's past its own deadline. A list's next page is requested only from the cloud's own Graph address. A token is cached in memory until five minutes before it expires, and discarded when the registration changes or Microsoft rejects it.
- **An invalid registration stops nothing.** It is saved whatever Microsoft responds. One not intact at startup is treated as absent (Entra ID off, every feature that needs it not configured), and the page says why until it is saved.

### Email

- **One message, two delivery methods.** A message is composed once, as MIME, and sent by the method chosen on the Notifications page (none, Microsoft 365, or an SMTP server); both receive the same bytes. Every message comes from one address, in the organization's name.
- **A letter and a layout.** Each sender provides a letter (subject, preview line, heading, paragraphs, label and value details, note); one layout, `web/templates/mail.html` and `mail.txt`, renders every letter.
- **The message.** Plain-text and HTML alternatives, plain text first, UTF-8 quoted-printable (ASCII lines of at most 76 characters, CR LF). Headers include `Auto-Submitted: auto-generated` and `X-Auto-Response-Suppress: All`, so no out-of-office reply goes to a kiosk. Each header stays on one line: control characters become spaces, non-ASCII text is RFC 2047 encoded, a long header is folded.
- **An address is ASCII only,** because it is written into a header as is. The Notifications and Sites pages reject a non-ASCII From, alerts or front desk address (an internationalized domain is entered in its `xn--` form). A non-ASCII recipient is that message's rejection; no server is asked.
- **Rendered by every mail client (must).** A test over every letter holds the HTML to what the least capable client renders: one column at most 600 pixels wide of tables marked `role="presentation"`; inline styles only; no stylesheet, script, web font, SVG, form, background image, `data:` image or remote resource; each background color also as `bgcolor`; a system font stack on every cell and paragraph; no pure white or black; a hidden preview line, a title, the language and explicit image dimensions; for classic Outlook, a fixed-width table and the pixel scale in Outlook-only comments; no links.
- **Branding.** A light-page logo that is a PNG or GIF of at most 200 KB is embedded as a `cid:` part, shown within 240 by 48 pixels; any other logo is replaced by the organization's name in text. No image is ever loaded from the kiosk.
- **Through Microsoft 365.** `POST /users/{mailbox}/sendMail` in Graph's MIME format, as the mailbox the From address names: a shared mailbox, which needs no license. The permission is the Exchange Online role `Application Mail.Send`, assigned to the registration for that one mailbox (`docs/MICROSOFT365.md`); no token contains it, so only the test message shows whether it is in place.
- **Through an SMTP server.** STARTTLS on 587 (the default), TLS from the first byte on 465, or no encryption on 25 for a relay that supports nothing else, with a page warning while in use.
  - TLS 1.2 or later, with a certificate valid for the server's name. A pasted CA certificate is then the only one trusted; otherwise the system's CAs are.
  - With STARTTLS, nothing is sent to a server that does not offer it.
  - An account is optional, authenticates with PLAIN, and is never used without encryption (the page rejects that combination).
  - A message has 20 seconds, or less if its caller's deadline is sooner, for the connection, the handshake and every command. A session reads at most 64 KB from the server, the handshake included; more is a failure of the delivery method.
- **Failure handling.** A rejection of one message, or of its recipient, affects only that message. So does a temporary (4xx) reply with the enhanced status 4.2.1 or 4.2.2, which says that the recipient's mailbox is disabled or full: that message waits ("Notifications"). Any other failure is a failure of the delivery method, and nothing is sent until it is fixed: the server is unreachable or too slow, its certificate is not accepted, the account or the sender is rejected, the registration may not send as the mailbox, or a relay refuses to relay (5.7). Any other temporary reply, every 421 and a greeting other than 220 included, is a failure of the delivery method that also asks to wait ("Notifications"). An email that the server took whole and did not confirm is no failure: it counts as sent ("Notifications").
- **The test message** goes by the saved delivery method to an address the Administrator types; the page shows the result, with the SMTP server's first response line (at most 300 characters). Saving sends nothing.
- **Settings.** `mail/settings.json` (also whether Teams notifications are on) and `mail/smtp-password` in the data directory ("Host and process"). Clearing the account deletes the password, and so does another SMTP hostname saved without it; while SMTP is the delivery method, such a save is refused. Settings not intact at startup turn email off and stop nothing else; `mail_failed` is raised until the Notifications page is saved, and the page says why.
- **Never logged:** a recipient's address. A rejection of one message is logged with the server's status code only, since its text may contain the address.

### Notifications

The service notifies people of three events through two channels, email and Teams, each turned on or off on the Notifications page. A person is notified through every channel that is on and reaches them.

| Message | When | To | By |
| --- | --- | --- | --- |
| A guest is scheduled for you | A Host enters an expected guest | The person visited, unless that person entered the guest | Email and Teams |
| Your guest has arrived | A check-in is committed | The person visited, otherwise the site's front desk | Email and Teams; the front desk by email only |
| An alert was raised or cleared | The list of alerts differs from the list last sent | The alerts address on the Notifications page | Email only |

- **The person visited has no role** and no account: they are one of a site's people, as a directory sync provided them.
- **The two channels.** Email is on while a delivery method is set ("Email") and reaches a person with an email address. Teams is on while selected and the registration has its certificate and its cloud's Teams address ("Microsoft 365"); it reaches a person a directory sync identified by object ID or user principal name, for whom the Teams app is installed.
- **Who is notified of an arrival,** per channel, by the first rule that applies:
  1. The person a Host selected for the entry, if the guest names that person at the tablet and the channel reaches them.
  2. The one person among the site's people who has the name the guest gave, in upper or lower case, if the channel reaches them.
  3. By email, the site's front desk (an address on the Sites page), with whom the guest asked for.
  4. Nobody.
- **Message content.** The guest's name and company, the site, the date or time in the site's time zone, and who registered the guest; never the guest's email address, the answer to the US person question or the purpose of the visit. An alert message lists what was raised, cleared and still active.
- **The record is the queue (must).** No message is stored. Each channel reads check-ins from the record in order, from its own position stored in the settings; an expected guest's entry records, per channel, whether its message is owed; the alerts are compared with the list last sent. Beside them, the settings name the messages that wait for their recipient's mailbox. A check-in, a saved entry or a save of the Notifications page triggers a delivery no request waits for; the scheduler retries every minute. One delivery runs at a time, its two channels in parallel.
- **Within the hour or not at all.** An arrival or entry older than an hour is skipped.
- **A failing channel blocks only its own queue.** A rejection of one message affects only that message. While the channel itself fails, nothing later is sent through it, its alert (`mail_failed`, `teams_failed`) stays raised, and it is retried every minute; the other channel continues.
  - One message has 20 seconds, its token and every call or command included. The visitor log has the same deadline for one visit ("Auditing").
  - A server that asks to be called later is not called through that channel before then, also when a check-in or a saved entry wakes the follower: Microsoft's Retry-After on a 429 or 5xx (seconds or a date), else five minutes for a 429 and for a mail server's 4xx reply that speaks of no single mailbox. A wait lasts at most 15 minutes, in memory only; a save of the Notifications page ends it. The visitor log waits likewise, until a save that changes it.
  - Email raises its alert at the first failure, and Teams when Microsoft rejects the request; otherwise (a timeout before the notification was sent, a throttling answer) Teams raises it only when the next per-minute run that calls Teams fails too. A run a check-in or a save starts, or that waits, does not count.
  - The first message accepted through the channel clears the alert.
  - A raised alert is stored with the channel's position, so a restart neither clears it nor emails it again. A message the shutdown interrupts is sent after the restart, also if the server had taken it and not yet confirmed it; one the server accepted before is recorded as sent.
  - A message that the server took whole and did not confirm, by its deadline or before closing the connection, is recorded as sent and logged as unconfirmed. It is the last message through its channel in that delivery; the next one waits for the next delivery.
  - One such message raises no alert. The second in a row raises the channel's alert, whose text then says that messages may not arrive, and not that none is sent. A test from the page counts in the row but raises nothing itself; the page says that it was sent and not confirmed. A confirmed message, any other failure of the channel and a restart end the row. A rejected recipient, and a test whose browser leaves before the answer, neither count nor end it. Whether the alert stands for this or for a failure is not stored: after a restart its text names both, until a message shows which it is, and so does the email that it was cleared.
  - Microsoft counts as having taken an email or a Teams notification whole if it answers with a 504, if an answer that accepts the message cannot be read, or if the message was written to its connection and no answer comes. Each message has a new connection that nothing else uses, since one kept from an earlier call may have broken unnoticed, and what is written to it reaches nobody. That connection speaks HTTP/1.1, since over HTTP/2 a server can turn a request away after it was written.
  - A message that was sent and cannot be recorded as sent, as on a full disk, is not sent again. It would otherwise go out every minute.
- **A mailbox that takes no message for now** ("Email") holds back its own messages alone, while every other one goes out. Each is tried again every five minutes for as long as it is due.
- **An address to which an email is refused,** for good or for now, or that cannot be mailed at all, is listed on the Notifications page and raises `mail_refused`; an arrival is announced to nobody else in its place. A refused test email only shows the reason. An address leaves the list once an email to it is accepted, a test included, when the page is saved, when email is turned off, or after a week, and the alert ends with the last one. The list holds at most 200. Microsoft 365 accepts an email to an address that does not exist and reports it only to the sending mailbox, so such an address is never listed there.
- **A person Teams rejects** (app not installed, person unknown) affects only that person: no alert, nothing blocked, email still reaches them. The service keeps who and when for one week, at most 200 people, or until Teams accepts a notification for them, a test included, and the Notifications page shows the count. The log records Microsoft's status and error code, never the message text.
- **While a channel is off, nothing new is owed through it, then or later,** and an entry made meanwhile counts as notified. Turned on, it starts at the end of the record, sends what an entry made before still owes within its hour, and email takes the alerts as they are then. A restore and a reset start both channels the same way, at the end of the record they brought in.
- **The alerts.** While email is on, the alert list is compared after the scheduler's other per-minute jobs, and a change produces one message. The first comparison, and every one while no alerts address is set, stores the list and notifies nobody. `mail_failed` is never mailed, and no alert is mailed in a delivery in which an email failed or was not confirmed; otherwise a changed list is mailed, also while `mail_failed` is raised from an earlier delivery, and an accepted message clears it.
- **The test notification** goes to the requesting Administrator's Teams account (their Entra ID object ID, else the user principal name from Active Directory), and the response shows whether the app is uploaded, installed for them, and allowed.
- **The log** records each message that was sent, was rejected or waits for a mailbox (type, channel, visit or entry, site), and once, when a channel's alert is raised, why it fails; while the alert stands, also why the first message fails after an unconfirmed one or a restart. It never records the recipient.

### Auditing

The installation records what happened in two places it cannot rewrite afterwards, both configured on the Auditing page: the service's log at a syslog collector, and the visits in a SharePoint list.

The service's log records every staff request and who made it, every sign-in and rejected sign-in, what the scheduler did, every alert raised and cleared, and the chain head at every start and once a day. It never contains a visitor's name.

- **Every line is forwarded (must)** within a second of being written to the file, unchanged and unfiltered; the file remains the complete log. Only a test message and the notice that lines may be missing go to the collector alone.
- **Format.** RFC 5424: facility local0, the severity of the line's level (error 3, warning 4, debug 7, otherwise 6), the line's own time, the host of the installation's public address as host name, the application name in lower case, no process ID, then the JSON log line.
- **Transports.** TLS (RFC 5425, port 6514, TLS 1.2 at least): the collector's certificate must be valid for the name entered and issued by the pasted CA alone or, with none pasted, by a CA the system trusts. TCP or UDP (port 514) for a collector that supports nothing else, with a warning on the page that lines then cross the network in clear text. A message is truncated at 8,192 bytes, which only the stack of a panic exceeds.
- **Client certificate.** For a collector that requires one, the Auditing page imports a certificate for client authentication, with the form and the checks the web server's certificate has. It is stored with its key in `audit/` and presented over TLS only. While the log is forwarded over TLS, `syslog_certificate_expiring` is raised once this certificate is within a fifth of its lifetime of expiry, and never more than 30 days before it.
- **The log is the queue (must).** The service reads its own log and keeps its place in it, so a line waits through an outage, a restart and a power cut for as long as the log is kept, and forwarding never slows a request. The place is stored every minute and at a stop, in `audit/forwarded.json` and not in the database, which a restore replaces while the log stays.
  - Retries come after one second, then at most every 30 seconds. A connection closed within five seconds of being accepted is a failed attempt.
  - Syslog has no acknowledgements. A line counts as delivered once its connection has lasted five seconds after it. At the service's stop it also counts when the collector closes its side of a connection that has lasted five seconds, and over UDP once it is sent. Any other line is sent again, so a line may arrive twice.
  - If the log no longer holds the last line forwarded, the collector first receives a warning that lines may be missing, with the time of that line. At a part of the log that cannot be read, forwarding stops and raises its alert, once the lines before it have been delivered.
- **Where forwarding begins.** Turned on, with the next line. Another collector goes on where the last one stopped, and a start of the service where the last run stopped, so the collector also learns why a start failed. After a start that could not read its settings, forwarding goes on there once the page is saved. At shutdown, the last lines have three seconds to be sent.
- **`syslog_failed`** is raised after five minutes unreachable and cleared once a connection has lasted five seconds. The outage is stored once the alert is raised, so a restart does not clear it; before that, a restart begins the five minutes again. Beside the alert's own lines, the log records the failure, with its cause, and the recovery once each. The page shows the connection, the cause of an outage, the last line sent, and how many lines wait and since when.
- **The test message** uses a connection of its own, which must stay open for two seconds: a collector that refuses it closes it sooner.

The visitor log keeps the visits as an assessment requires, under the tenant's own retention:

- **Every visit has an item (must)** from the moment the visitor log is turned on, created within a minute of the check-in, with the columns that `internal/audit/sharepoint.go` defines: the export's, and whether the details were purged here. The title is the visit ID. A purpose longer than a column's 255 UTF-16 code units is truncated in the list.
- **The item follows the visit:** a check-out, an undone check-out, a close by staff and the midnight close update it within a minute. A close by staff, the midnight close and the purge leave the state and end of an item whose state says that the visit has ended: a restore can have taken that end from the record.
- **SharePoint keeps the items (must).** The service never deletes or empties an item; purging a visit's details here marks its item purged and keeps its text. A visit purged before SharePoint took it, as in an outage longer than the retention period, gets an item marked purged, with what the record still holds and no guest details.
- **The record is the queue.** The list follows the record's changes to visits from its own position, `audit_sharepoint` in the settings, writing each visit as it is at that moment, found by visit ID, so a second write changes nothing. A run follows at most 200 changes and begins no further visit after 20 seconds; writing one visit has 20 seconds. While SharePoint has asked to be called again later, nothing is written ("Notifications").
- **Nothing from before.** Nothing is owed for a time the visitor log was off; a visit that began before and ends after gets its item when it ends. A restore and a reset start the list at the end of the record they brought in; an agreement published after that can take the version number that an older item names.
- **A visit that SharePoint does not accept blocks the queue** behind it and is retried every minute. `sharepoint_failed` is raised at once when Microsoft rejects the visit, and for any other failure (a timeout, throttling) when the next run that writes fails too; it is stored with the list's position until SharePoint accepts the visit. Beside the alert's own lines, the log records the failure and the recovery once each, with the visit ID and its site, never a name, and for a rejection Microsoft's status and error code without their text.
- **The tenant creates the list** with the commands in `docs/MICROSOFT365.md`; the registration may write to that one site and creates nothing there. A save that turns the visitor log on, or names another list, first finds the list by the site's address as a browser shows it and by its name, and reports a missing list, a missing grant or a missing column by name, saving nothing.

**Settings.** `audit/settings.json` in the data directory holds the settings of both ("Host and process"). If they are not intact at startup, nothing is forwarded or written and nothing else stops; the alert of each destination the file had turned on (both for a file that cannot be read) is raised until the Auditing page is saved, and the page states why the settings did not load.

### Web hardening

- Headers: `Strict-Transport-Security`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a `Permissions-Policy` that denies camera, microphone and geolocation.
- An uploaded file is stored as the type its content shows, never the type its name or the browser claims. A logo is a PNG or a GIF with a valid header, or a well-formed SVG that declares no entities; a background is a PNG, a JPEG, a GIF, an MP4 or a WebM.
- A page shows a logo only as an image, where nothing in an SVG runs, and the file's own route responds with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`, so an SVG opened directly is equally inert.
- Every state-changing route has cross-site request protection through `http.CrossOriginProtection`, with no bypass patterns.
- All input is validated server-side for type, length and character set. A staff form is read whole before its handler runs: a form that is incomplete or over the size limit is refused with 413 and saves nothing, and a multipart form is accepted only on the five routes that take a file and refused with 415 on every other. All output goes through `html/template` contextual escaping. All SQL is parameterized.
- In the CSV export, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so nothing typed in the lobby runs as a formula on a staff computer.

### Host and process

- The container is unprivileged, with nesting off and no bind mounts from the host, and runs no time-sync service and no SSH server. The service user owns only `/var/lib/visitor/`; the binary and config are root-owned and not writable by the service.
- **The service only makes requests.** It changes nothing in the container: it writes an Administrator's choices for the web server, its certificate, the update schedule and the log retention period into `system/` in its data directory: choices from fixed lists, a number of days within limits and, for a certificate, one file holding the certificate, its chain and its key. A request in a newer format version than the release's own (after a rollback) is not read: the pages and the root job change nothing, start no update run, and say why.
- **Root decides.** The root job, `visitor system`, is started every minute from root's crontab and is the only code in the binary that runs as root. `visitor system setup`, run by hand, issues a setup code ("Staff access"). The update run asks the same program what has its rules here: `system module` names the cryptographic module to build Caddy with, `system verify PROGRAM` judges a build of Caddy against what is in force before it is installed, and `system verify` proves what the web server serves. Any other word after `visitor system`, and any after `visitor version`, prints the usage text. The process cron starts hands its minute to a single `visitor system watch` process, which runs again as soon as the request or an uploaded certificate changes or an update run ends, so a change requested on a page is under way within seconds and the pages describe the web server that runs. An uploaded certificate is taken only together with the unanswered request its file names. The response, shown on the page, reports anything the root job could not do, such as start an update run. A web server change that failed stays in it until another one is made, with the time at which it failed. The start of an update run is saved in the root job's state before it is made, and undone if it fails: while the state cannot be saved, no update run starts.
  - While an update run that was cut short has left a build without its verdict, it does nothing but start that run again.
  - It reads `system/` through `os.Root`, never blocking, accepts only PEM and only a request whose every field is known and every choice in its list or within its limits, and checks a certificate and its key itself. A run gets four minutes, and a failed change one more minute to restore the previous state.
  - A `system/` folder other than the one it answered (by device and inode), as after a data directory was copied from an old container, brings a request acted on there: its Update now, check and Let's Encrypt serials are taken as handled, and its choices go in force without a confirmation.
  - The web server's configuration is generated from the checked values: of what an Administrator typed, only a host name whose characters were checked reaches it. A restriction of the hostnames answered is accepted only from a browser connected under an allowed name.
  - A change is resolved as a whole against what the installed Caddy accepts and against the certificate's key, or touches nothing. Caddy, as its own user, validates its files in a staging folder; then the files in force are copied to a root-only journal, the new ones are put in place, and Caddy restarts. The service's health check must succeed through Caddy, Caddy's process must run the installed program, and the root job's own client must find exactly what was asked for (the certificate and chain, and for the certificate the ACME client issued, that the chain still leads to the roots it was checked against at install for its name; each key exchange group, TLS 1.2 and each of its suites, a resumed session, port 80, that HTTP/3 is advertised exactly when it is on; in FIPS mode, that Caddy's alert refuses a client that offers only ChaCha20-Poly1305, and that the same client connects with AES-GCM), or the journal's files are restored. A restore that cannot write one of them leaves the web server running and is tried again every minute.
  - A change that may shut out the browser that asked for it (a TLS version, group or suite taken away, FIPS mode turned on, a self-signed certificate or one from another authority, or any change while another waits) is kept only if a browser confirms it over the new settings within three minutes; otherwise the root job restores the journal by itself. The next run undoes a change interrupted before it was proven. Removing the request file restores the defaults without a confirmation, FIPS mode off among them, and so does losing it. While no web server is left to apply them to, the root job states at least the mode as off, so that the next build starts without it. What the web server starts from and the host name for its health check are written again within a minute if they are lost, from the choices in the root job's state or, without that, in its last answer.
  - Choices that failed or went unconfirmed are tried again only when they are saved again, with a certificate that an Administrator installs, or after a request that could not be read. The defaults, after the request file was removed, are tried again with every new program of the web server and at every full hour. A release that writes the configuration differently brings that of the choices in force up to date and no other.
  - It deletes the files of the service log and of the update run's log that are past their period. A request without a period, or a request file removed, leaves the period as it is.
  - The policy in force is proven again whenever the configuration, the certificate, Caddy's program or its process changes, and at least every hour. A failure raises `tls_failed`, and the page names what did not match; no policy is weakened to make it pass. `certificate_expiring` is raised once the served certificate is within a fifth of its lifetime of expiry, and never more than 30 days before it.
  - **FIPS 140-3 mode** is part of the policy, not another build. The update run builds Caddy with the newest Go Cryptographic Module that has a CMVP certificate and that the installed Go carries. `system.Validated` names each by its version, the SHA-256 of its source archive and its certificate, and all are compared exactly (**must**): another version, a suffix, or an archive that differs is not validated. Caddy's service script states the mode at every start (`GODEBUG=fips140=on`, or `off`, which is the default), from `caddy_fips` in `/etc/conf.d/caddy`, so one program serves both, and turning the mode on needs no build. While the mode is required, the web server never runs a program without a validated module: no build without one is installed, none leads back to Alpine's Caddy, and with nothing to go back to the web server is stopped until an update run has a build that serves in the mode (**must**). The page shows the module, the mode in force and its last proof separately. The mode covers the connections that the web server serves. It makes no statement about the service and its own connections, the container or the site.
  - **Certificates from Let's Encrypt** need a hostname and an accepted subscriber agreement, by DNS-01 (the default), HTTP-01 or DNS-PERSIST-01 (marked preview). They are ordered never by root or the service, but by `visitor acme` (lego 5) as the user `visitor-acme` (no shell, no password, home `/var/lib/visitor-acme/`), reading nothing of the service's; its job file, `/etc/visitor/web/acme.json`, holds no secret. For HTTP-01 lego answers the CA itself, on `127.0.0.1:81`, to which Caddy passes the challenge path of port 80 whatever the method. The port is below 1024, so that the service, which can gain no capability, cannot listen there in its place (**must**): Alpine's package gives lego that capability, and `no_new_privs` withholds it when the service starts the program.
    - **What root provisions** in `/etc/visitor/acme/`: the DNS provider's credentials (`<provider>.env`, with any key file it names), the account binding a CA may demand (`eab.key`), and optionally `acme.conf` (resolvers, another CA). Each is root-only and made readable by the client's group; a file every user can read, a link, and the variables `PATH`, `HOME`, `LD_*` and `LEGO_*` are refused. Credentials reach lego in its environment, never on its command line.
    - **Test configuration** runs the method's preflight and a real order at the staging CA, from which nothing is ever installed. Nothing is ordered from the production CA until a test of the same hostname, key type, method and provider has passed. For DNS-PERSIST-01 the kiosk never writes the record: the page shows the one lego asks for.
    - **Installing.** The root job reads the result and the certificate through `os.Root`, without blocking and with a size limit, and installs a certificate only if its key matches, its only name is the hostname, its key type is the chosen one, it is valid now and for server authentication, it chains to the CA's roots, and its issuer is not a staging one. The install is the same change as an import, with its journal and its proof, and waits for no browser to confirm it, as no browser asked for it. It is not read while a run holds its lock, and an expired certificate left by an earlier order is left alone; a failed install is tried again an hour later, before anything is ordered again. The certificate in force is never discarded or replaced with a self-signed one.
    - **Renewal.** One run a day, plus a random delay of up to an hour; lego renews when the CA's renewal information (ARI, RFC 9773) says, or at a third of the lifetime remaining. A failed run is tried again after an hour, doubling up to a day, or at the CA's Retry-After if that is later and within a week. Nothing is ordered at a restart. Renew when due runs at once, at most once in ten minutes. Another hostname or key type is ordered as soon as its test has passed. `acme_failed` is raised when orders have failed for a day, when the client is on and nothing could be ordered for a day (its setup is broken, or a test of the saved choices has not passed), or when a certificate could not be installed.
  - No request can enable TLS below 1.2, remove forward secrecy, or enable Caddy's admin endpoint, so nothing in the container but this run can reconfigure Caddy.
- Caddy holds a request for up to 15 seconds (`lb_try_duration`) while the service's socket is unavailable, and of the requests that reached the service sends only a GET a second time, so a restart is a pause, not an error. Caddy itself runs under OpenRC's supervisor as the user `caddy`, whose one capability is to bind the ports below 1024. Its restart ends the open connections within three seconds, and the next process starts only once the last one has ended (**must**).
- **One service runs at a time.** The service holds a lock on `visitor.lock` in its data directory for its whole life, from before it touches the database or the socket; a second one waits until the first ends. A start through OpenRC ends only once the supervisor's pid file names the supervisor. The supervisor restarts an exited service without limit, and a restore or a reset ends the service with exit code 0. Every scripted restart of the service, the update run's and provisioning's, holds the update run's lock, a file that only root can open.
- All file access by the service goes through `os.Root` scoped to the data directory, except its own log, which it only reads, and paths it builds itself: SQLite's files, and the paths of the key, the host key and the credentials file given to `scp` and `smbclient`.
- **Secrets** are root-owned files with mode 0600, never in the repository, logs or error pages: the read-only deploy key of an installation that follows a private copy, and the certificate's private key, which Caddy's group can read. An uploaded key stays in the service's data directory until the root job has taken it, and the key of a signing request created on the TLS Certificate page until the certificate issued for it is in force. No page shows a key.
- **The service user's own files** hold what an Administrator enters at run time and the keys the service generates, with mode 0600 in the data directory, each replaced atomically: `auth/`, `m365/`, `mail/`, `audit/` and `backup/`, each with its page's settings, passwords and keys. No snapshot contains them, a restore or a reset leaves them unchanged, and a password among them is never shown again once saved.
- The service cannot modify its own log: it is started through `su`, and a root process at the other end of its output pipe appends each line to a file that root owns. The service's group can read that file, for the Service Log page and for forwarding.
- Logs never contain visitor names or email addresses, a password, or a second-factor code. They identify the visit and the user by ID.
- Each requirement in this section is enforced by a test or an end-to-end assertion. The container was checked against the CIS distribution-independent Linux benchmark as far as it applies to Alpine in LXC; the exceptions are trade-offs in `docs/DECISIONS.md`.

## Backups, restore and reset

The container is disposable and never backed up whole: one script rebuilds it, so only the database is kept. Backups are an Administrator's choice, all off on a fresh install. While no copy of the record leaves the container (no backup scheduled over SSH or SMB, no auditing to a syslog collector or the SharePoint visitor log), every Administrator page shows a plain notice, not an alert, that says so, and the setup checklist's step stays open.

The page has a schedule (off, or daily at a time in the first site's time zone), a destination (this container only, SSH or SMB), and four actions: Back up now, Download, Restore, Reset. A backup is due whenever the latest scheduled time has passed without a successful backup, so a new schedule backs up within a minute and a failed backup is retried an hour later.

### Backups (**must**)

- One job performs every backup: it writes a snapshot with `VACUUM INTO` to a file named for the weekday (`visitor-monday.db`, in `snapshots/` of the data directory), then copies it to the destination under the same name. Each location keeps seven files, each overwriting the one a week older. A snapshot that fails leaves no file.
- Back up now runs the same job, which also tests a new destination. Leaving the page does not stop it: a copy that is cut off leaves a broken file at the destination. Download sends a fresh snapshot to the browser.
- **SSH.** The service generates its own key pair once with `ssh-keygen` (again if that was cut off), and the page displays the public key to install on the target, so no secret is typed or displayed. The target's host key is recorded on the first successful connection (`StrictHostKeyChecking=accept-new`) and displayed as a fingerprint; if it changes, the copy fails until an Administrator ticks "forget the recorded host key".
- **SMB.** The password is entered once and never displayed. It is stored only while SMB is the destination: saving another destination deletes it, and a save of another server without it is refused. The copy uses `smbclient`, which needs no mount, and requires SMB 3 or newer with encryption.
- The copy runs the system's own `scp` or `smbclient` as the service's user, with a fixed path, a fixed argument list, an empty environment and a timeout, never through a shell; neither program reads a configuration file. The SMB password reaches `smbclient` in a credentials file, never on the command line.
- Every field an Administrator enters is validated against a strict allow-list before it is stored: letters, digits, dot, hyphen and underscore for host, user, share and domain, plus the forward slash for the folder. No field may start with a hyphen, so no input can become a command-line option or a command.
- The backup settings, the key pair, the recorded host key and the SMB credentials are files in `backup/` of the data directory ("Host and process").
- A failed backup raises `backup_failed`, which the next successful backup clears. A backup that the end of the service cuts off is repeated at the next start if it was due. Any other counts there as failed.

### Restore and reset (**must**)

A restore replaces the database with an uploaded snapshot. A reset replaces it with an empty one (no visits, no NDA text, no enrolled kiosks) and keeps the sites, the settings and the look. Both replace the whole record, so both are hard to trigger by accident and impossible to perform without a trace:

- **An upload is validated before anything changes.** It is streamed to a file in the data directory, opened read-only with `trusted_schema=OFF`, and must pass SQLite's `integrity_check`, the kiosk's `application_id`, a schema version no newer than the running binary's, tables, indexes and triggers exactly as the migrations create them for that version, and Verify. A file that fails is deleted, the page names the failed check, and the database is not modified.
- **The swap happens at startup.** An accepted upload, or a reset, is staged as a pending file and the service shuts down gracefully; the supervisor restarts it, and startup moves the new database into place, so no request handler ever replaces a database. The old database stays until the last step, a single rename, so the next startup completes a swap interrupted at any point. A staged file that cannot be moved into place is discarded with an error in the log, and the service keeps its database.
- **The record shows that it happened.** The new database's first event is a `restore` or `reset` event whose replaced head is the last `row_hash` of the replaced chain, and the log line names the Administrator and both heads; the Administrator who performed it cannot remove either. A database that cannot be read is still replaced: the event names no head, the tablets must enroll again, and the log says so.
- **Each asks for confirmation twice.** Each has its own form, whose button works only after the service's host name is typed: the browser restricts the field to that name without a script, and the server checks it again before it reads the file.
- **Everyone signs in again afterwards.** A restore brings back the snapshot's users. After a reset there is only the first account, with the password that the reset's form asks for.
- **A restore keeps this installation's tablets as they are.** A tablet enrolled or revoked here stays so, whatever the snapshot holds, and keeps its number unless the snapshot has another tablet under it; a tablet known only to the snapshot keeps the snapshot's state. On an installation with no row for such a tablet, the snapshot's enrollments return, including a tablet revoked after the snapshot was taken; revoke it again on the Kiosks page.

Limit of a restore: an uploaded database whose chain was rebuilt from the start passes Verify, the chain's limit ("The record"). The `restore` event and the log line cannot be avoided, and a head recorded before the restore is not found in a rebuilt chain.

### Safety copies (**must**)

Before the database is migrated, restored over or reset, the service saves a copy of it in the data directory, named for the operation: `before-migration.db`, `before-restore.db`, `before-reset.db`. A newer copy replaces an older one of the same name, and the scheduler deletes each copy after seven days. A copy that could not be finished is deleted.

## Perpetual automatic updates

The container updates itself unattended, every night unless an Administrator chose other days or another hour, and rolls back if the service is unhealthy afterwards. There is no CI system: code is checked in the lab and pushed to GitHub. A release is a version tag on `main`; the container fetches the newest, builds it with the newest release of each of its modules, and swaps it in.

Releases are not signed: anyone with push access to the repository can ship code to the kiosk, and so can whoever publishes a release of Caddy or of a module, whose files Go's checksum database only shows to be the same for everyone. The repository is protected where it lives: multi-factor authentication on the GitHub account, rules on `main` and on the release tags, a read-only fetch, and the rule that a release tag must be on `main`.

Manual tasks: run the release command, renew the certificate, and add a newly validated Go Cryptographic Module to `system.Validated`. A module's newer release fails the check until `go.mod` names it ("Baseline"); that update is committed and is no release, because a kiosk takes the module by itself. Everything else stays current by itself: the system packages, the Go toolchain included, through each run's upgrade; the standard library, Caddy and the modules of both programs through a new build; the schema through the migrations at startup; the kiosk page through its own reload; the tablet through its MDM.

### Releasing (**must**)

- `scripts/check.sh` is the single quality gate: formatting, `go vet`, `staticcheck`, `shellcheck`, the searches for em and en dashes and for private keys and access tokens, the tests with the race detector, both pages in headless browsers, the coverage floor, the search for a newer release of any module, the time budgets, and a release build. It runs in a lab container, never on the workstation.
- `scripts/lab/advisories` scans the whole stack for published advisories: the source and the build, Caddy, and Alpine's packages, the last two as a kiosk of the last end-to-end run to pass had them, and for a release a kiosk of the run that the release was accepted with (**must**), whatever ran since. The report gives the time of that list. No advisory gates a release or a check.
- `security/assessments.json` holds the maintainer's assessment of each advisory in each component, and every report is generated from it and the scans (**must**), so that no two can differ: the page `SECURITY.md`, a release's page and its files. A record is *affected*, with what an administrator has to know and do, *not affected*, with a justification of OpenVEX and a statement, or *fixed*. A finding without a record is *under investigation*, and one that affects a kiosk stays until its record says otherwise, even when no scan finds it any more. A statement says no more about an attack than its advisory does.
- An advisory has a detection level, which is the scanner's finding whatever the configuration: a function that is reachable (in the build, that is present), a package that is only imported, a module that is only a dependency, or an Alpine package that is installed. A record that says *not affected* names the level it was made for, and a scan that finds a closer one puts the advisory back *under investigation* (**must**). The command also prints, as reasons to look again, an advisory that its publisher changed after the assessment, and a change to the Caddyfile, to what writes it, or to how Caddy and its modules are chosen, built and started since the assessments last changed. An advisory's severity is the CVSS score in the CVE record, of the authority that published the CVE or else of one that added to it, always with the issuer; no rating is ever made up here. *Not rated* and *Unavailable* are different things: no score exists, or the record could not be read.
- `govulncheck` scans the service and Caddy. The service is built with the kiosk's version of Go, and its build is scanned with its symbol table. A kiosk's Caddy has none, so the builder puts its source together again from what the installed program lists (its modules, the Go version, the build settings and the cryptographic module) and scans that. Other modules than the installed one's mean that it was not scanned, and so does a build of that source that is not the installed file, bit for bit (**must**). Of Alpine's own Caddy, which a kiosk runs until it has built one, only the modules are compared. No advisory names the cryptographic module, only Go, so every report that lists the scans says that this one does not cover it (**must**). Alpine's packages are looked up in OSV by their source package and version, together with one version known to have advisories; no advisory for that one means that they were not scanned.
- A scan without a whole result reads *Not scanned*, never as finding nothing (**must**), gates nothing, and leaves its component's records in the report without a version. A report is not whole without the scanner's configuration, the date of the advisory database or the list of scanned modules, or with a message that cannot be read. The reason is printed for whoever runs the command and never published: it can name an address of the lab.
- The check fails when a file of the repository holds the first line of a private key, or text in the form of an access token of GitHub, Proxmox, AWS, Google, Slack or Anthropic. It names the file and never the match.
- The tests of a package run in parallel and in random order: every test starts with `t.Parallel()` or says in its comment why it cannot (`Not parallel:`). The time budgets run after the other tests, one package at a time, with nothing else running on the builder.
- The check fails when the tests run less than 85% of the statements of the service's own packages, not counting the test doubles and the lab's driver.
- `scripts/release.sh vMAJOR.MINOR.PATCH` is the only way to create a release. It refuses a working tree that is not clean or not level with `origin/main`, a `CHANGELOG.md` that does not begin with the version's section, and a tagger address that is not a GitHub noreply address. It also stops unless GitHub, read without signing in, shows active rules that keep `main` from being overwritten and deleted and `v*` tags from being moved and deleted. It then runs the check and the end-to-end test, and only when both pass makes the security assessment, creates the annotated tag and pushes it, so a tag means "this commit passed". A run that passed on the same files in the last day is not repeated. What a run tested is named by git's tree: every path, mode and content that a commit would hold, untracked files included. So a run before the commit counts for it, and one changed file makes it count for nothing. Records from a time ahead of the clock or without their kept files do not count, nor does an end-to-end run that updated from a release that is no longer the newest. There is no Git hook.
- A run that passes leaves its records in `.lab/evidence/`, in a folder named for the run, the tree and the time, which is the only sign that it passed. The folder is put there whole, as the run's last act; a run that failed, was interrupted, or whose tree changed meanwhile leaves none (**must**). For the check: its output, each package's time, the measurements, the versions of the tools, and the digest and build information of the release build. For the end-to-end run: each story's output, the measurements, the release it updated from, and the release, the packages and the Caddy modules of one of its kiosks. A release leaves the names of the two runs it was accepted with, the scanner's reports, the assessment and its files in a folder named for its commit. The records of a tree that no tag names are removed after a day; nothing of them is committed.
- Last, the script creates the release page on GitHub, named for the tag: the release's section of `CHANGELOG.md`, with the required action and a warning for each advisory that affects a kiosk above its first heading; the security assessment, with unaffected advisories and scan details folded; and the files with their SHA-256. The section is read from `main`, where its text can be corrected after the release.
- A release has three files: `belvedere-TAG.cdx.json`, a CycloneDX list of every part (the service's modules, Go, Caddy with its SHA-256, its modules and its cryptographic module, Alpine's packages) with the advisories; `belvedere-TAG.openvex.json`, the statuses with their justifications; and `belvedere-TAG.security.json`, the whole assessment with severities, versions, scan coverage and database dates, as `security/assessment.schema.json` describes it. Each must match the schema of its format, or none is published. The page is done only once GitHub reports each file's SHA-256.
- `scripts/release.sh page vMAJOR.MINOR.PATCH` creates or completes only that page, for a tag already on GitHub, from what the release kept. It never scans again, never replaces a file, and stops where it would drop a page's assessment.
- `main` on GitHub rejects force pushes and deletion, and tags matching `v*` cannot be moved or deleted. The kiosk does not rely on those rules alone: its fetch never forces, and a run stopped by the fetch raises `update_failed`.

### Update run (**must**)

The update run is one script that runs as root, `deploy/update/visitor-update`, whose comments document its steps. Requirements:

- **When.** Root's per-minute cron job starts it when the schedule makes it due: on a chosen day, once its hour has passed, if none started that day (the Updates page shows the next start by the same rule, and a check is not an update); after a random wait of up to the schedule's delay (30 minutes by default) so that installations do not all hit the mirrors at once; Update now starts it within seconds. The root job waits, not the run: Update now takes the place of the run that waits, and once the schedule is turned off, loses that day or gets an hour that had not come when the wait began, that run does not start and the day is open to the new schedule. A run that could not start when its wait was over, as while the container was off, is made up for on the same day, and after midnight only within an hour of the end of its wait. With automatic updates off, only Update now runs it, package upgrades included. An unknown argument starts nothing. A run that finds another in progress waits, and after ten minutes ends with exit code 75, having done nothing.
- **What runs.** The Updates page lists the kiosk's components, to be held against `SECURITY.md`, each with its name, a link to its project and its version: Belvedere, Caddy, Alpine Linux and Go; then the modules of each of the two programs, Caddy's with its cryptographic module, under the program's build, the SHA-256 of its file, and when it was built and last checked for newer versions. The versions of Go and of the modules are those in the builds' files `inputs`. Words in a color mark a version for which the last run or check found a newer one, one that its author withdrew, and one that the last update brought, with the version before it; muted words mark one that is held back because Caddy cannot be built with the newest. What was found is what the run left for the page in `/var/lib/visitor-update/`, as the files `modules`, `modules.caddy` and `packages`: the service itself asks no module proxy.
- **Two programs,** the service and Caddy, are kept at their newest release, each in a part of the run of its own: what stops one part does not stop the other, and the run then names the step and ends as failed. The service goes first: its release brings the service script of the web server and the rules by which a build of it is chosen and judged, and that build is tested with the service behind it. A program that does not start on this processor comes before everything newer: it is built again from what is kept, without network, and the service is asked at its own socket until a web server starts here. The run waits up to ten minutes for a change of the web server that is still to be confirmed or undone, and then leaves the web server alone.
- **What it shows.** Progress goes to `/var/lib/visitor-update/log`, which the Updates page displays live, with any credential in the URL of the module proxy removed. At the end the file is appended to `/var/log/visitor-update.log`, which is kept as long as the service log.
- **Output format.** Each line the script writes itself is a timestamp and at most 60 characters, so that no line wraps in an 80-column console; a longer text takes more lines. The first line states what started the run; a run that stopped names the step, prefixed with `ERROR:`. A program that is built again at the version it has is named with what changed, such as `Built Caddy v2.11.9 in 96 seconds (module huandu/xstrings v1.6.12 -> v1.7.0).` The last line, which tells the page that the run has ended, is one of `Update completed`, `Update failed`, `Update check completed` and `Update check failed`.
- **Update check.** Check for updates runs the script with `--check`: the same steps, acting on nothing, reporting what a run would install, completed if it reached the end. The web server's modules that have newer releases it names, but does not promise: whether Caddy compiles with them takes minutes to find out. If their newest versions cannot be read, a check that finds nothing else to build for the web server has failed. It raises and clears no alert. A run that finds nothing newer behaves like an update check.
- **The packages.** `apk upgrade --available` from the official repositories. Alpine's Caddy serves until the kiosk has built its own, and is restarted while the program it runs is no longer the file on disk, also after a run that failed once the upgrade had replaced it. Its package is removed once two builds of the kiosk's own are there: the one in use, and the one to go back to.
- **The fetch** retrieves `main` and the release tags from the repository URL in `/etc/visitor/repository` (readable only by root), or else from the project's own repository, over HTTPS with no credential or over SSH with a read-only deploy key and that host's pinned key. A URL with a password, or with a user name over HTTP, is refused and counts as a failed fetch. The fetch never forces: if `main` moved backwards or a tag moved, that part of the run stops. Its root-only copy, `/var/lib/visitor-update/repo.git`, is a cache that a run recreates when missing and cleans of a lock file left by a fetch cut short. A failed fetch stops the service's part of the run. A repair (below) fetches nothing.
- **The target** of the service is the highest `vMAJOR.MINOR.PATCH` tag on `main` that is higher than the running release and not recorded as failed. That of the web server is the highest release of Caddy 2 that is not recorded as failed and that the installed Go can build: no prerelease, none that its author retracted, and never one below the running release. A release of another major version is named and not taken. Without a higher target, the running version is built again when anything that decides its build changed: the Go package, the processor level, the newest release of a module, or for Caddy the cryptographic module or its service script.
- **The modules.** Before a build, the build user asks a module proxy for the newest release of every module the program is built from: `proxy.golang.org`, or the proxy whose URL is in `/etc/visitor/goproxy` (readable only by root, because a URL can contain a password), and never a module's own repository (`GOVCS=*:off`). A version that no `go.sum` at hand names is taken only if Go's checksum database vouches for it. A version to install is built with the newest modules and, if that build fails or does not pass its health check, with its own: the versions in its `go.mod`. The running version, built again for another Go version or processor level, goes back to the modules that it has before its own, which can be much older. With only newer modules to take, it is built with them or stays as it is. If the newest cannot be fetched, the run goes on with the next of these and ends as failed; what arrived is kept until a run has fetched all it asked for, because over a slow line the first web server takes several.
- **Caddy's modules** are chosen by `visitor caddy` (`internal/caddy`), which the build user starts. The program is upstream's own `main.go`, taken from Caddy's verified module, so it is the standard build. Caddy does not always compile with the newest release of each module. The compiler names the packages that fail. Of the modules that these use, one more at a time goes back to the release that Caddy names, until the packages compile, and each then gets its newest release that works. An older release of a module takes back every other that needs the newer one, so the module that takes back the fewest goes first: held back is the cause, not a module that it needs. No prerelease is taken unless a module asks for it. The build keeps a list of the modules held back, which the outcome names; a later run searches again only once one of them, Caddy or Go has another release, or after a week. A module that needs a newer Go is held at the release before it.
- **The build** compiles a release from a clean export, and Caddy from the folder that `visitor caddy` made, as a dedicated build user at the lowest scheduling priority, with at most four compilers at once, `CGO_ENABLED=0`, `-trimpath`, `-pgo=off` and `GOTOOLCHAIN=local`, without network once the modules are fetched (`GOPROXY=off`). No command of the build user runs for more than an hour, has a terminal or holds the run's lock, and whatever it left running or planned in a crontab ends before and after each build. On x86-64 it is for the highest processor level whose every feature all processors of the container have (`GOAMD64`, v1 to v4); if their features cannot be read, nothing is built and the outcome says so. Caddy is also built with its cryptographic module (`GOFIPS140`). A build's file `inputs` names all that decides the program: the Go package, the command line with its settings, and each module with its checksum. Any computer with that Go version makes the same file from them and the build's source, and the end-to-end run fails unless the builder does, for both programs. A build does not start with less than 2,200 MB of free disk space for Caddy or 800 MB for the service, since a full disk would keep the service from saving a visit. Tests do not run here: they ran before the tag was created.
- **What is kept.** The packed modules of each build that is kept stay in `/var/lib/visitor-build/modules/`, a folder for each, with links in place of copies where two share a file. From them, the build's own files and, for the service, the copy of the repository, either program is built again without network, whatever happened to the other one since. The file `digests` in each folder has the SHA-256 of every file there. A run checks them before it chooses modules, leaves out what is missing or damaged on the disk, and fetches it again, also when nothing newer is there; Go checks each archive against `go.sum` as well. The modules of a build that is gone are deleted.
- **The swap.** Each build is its own folder in `/usr/local/lib/visitor` or `/usr/local/lib/caddy`, with the program and what belongs to it: for a release its Caddyfile, the service scripts of both programs, the log rotation and the update script, for Caddy the service script of the release that built it. It is reached only through the link `current` beside it, so all of that updates and rolls back with the program. The folder's name holds the version, for a release its commit, the Go version, the processor level and a digest of `inputs`, so the same inputs are not built twice. Once all files are on disk, one rename switches the link. Never switched in are a script that the shell cannot parse, a configuration that Caddy rejects (while no web server starts on this processor, its next build is tested with it), and a build of Caddy that reports another version than the one chosen, has no validated cryptographic module, or rejects the policy in force. The build user made Caddy's program, so root never runs it: the user `caddy` does.
- **The health check** of a release polls `/healthz` through Caddy for up to 60 seconds until it returns 200 with the target's version. That of Caddy is the root job's proof of all that is in force ("Host and process"), except whether a certificate from Let's Encrypt is still trusted, which no build can change. On failure the link is switched back and the build is recorded as failed, by its version, by what built it and with the cause, which every later run names when it skips it: only a higher version, or a build with another Go version, processor level or module version, is tried then. A version that an operator writes into the record alone stays held back until its line is removed. A build with newer modules than its version's own is recorded as theirs: the version does not count as failed, and its own modules are tried next. A build that does not compile is recorded in the same way, unless the compiler named no line of the source, as when memory or disk ran out: that one is tried again. A build of Caddy that is refused before the switch is recorded, too, unless the web server in use rejects its configuration as well. A new release of Belvedere clears the record of failed web servers, since it may bring what they lacked, and so does each change of the settings or the certificate that the root job has proven; what an operator wrote stays. If the previous build fails the same check, something else is the cause, for a release a system package: that part of the run reports this and stops. On success the build that ran before is kept and older ones are deleted; a build of the running version again leaves the version before it in place.
- **A run cut short.** From before the switch until the health check's verdict, `/var/lib/visitor-update/pending`, or `pending.caddy` for the web server, names the incoming and the replaced build, and says whether the incoming one has newer modules than its own. A run that finds the file (except an update check) finishes that health check and any rollback before anything else; a build that does not start on this processor gets no verdict, and the one before it takes its place. The root job starts such a run within a minute; where the root job's own program does not start, a repair (below) finishes the run. The next run appends the output of a run that a kill or a power cut ended to `/var/log/visitor-update.log`.
- **The outcome** is written to a root-owned status file that the service reads. `update_failed` is raised by a failed step, by a newest version recorded as failed for as long as it remains the newest, by newest modules that failed or could not be fetched, until a run takes them or newer ones, by a release of Caddy that needs a newer Go, and by a change of the web server that is still unconfirmed when the run comes to it: the alert means that the newest code is not the code being served. A module held back because Caddy cannot be built with it raises none, because no run can change that.

No update requires a reboot: the container shares the host kernel. A program built for a processor level does not start on a lower one, which a container gets only by starting on another host. Root's crontab therefore starts a **repair** once with the container: the update script without an argument, which cron can start although none of the kiosk's own programs does. It ends at once unless a build in use is for a higher level than this processor's or was never verified; otherwise it only builds the running versions again, or finishes the run that was cut short. Root's daily jobs start one, too, for what the first could not do.

A broken system package cannot be rolled back automatically, because Alpine keeps only the newest version of each package; the kiosk stays down until a person fixes the package or an upstream fix arrives. A package update never touches the database.

### Rules that keep updates safe (**must**)

- Migrations only add: a new table, a new index, or a new column that is nullable or has a default. Nothing is renamed, dropped or changed in type, and every statement names its columns explicitly. An older binary therefore runs against any newer schema, so a rollback is safe however many releases apart the two builds are. Each migration runs in a single transaction.
- `GOTOOLCHAIN=local` means Go never downloads a toolchain. A module comes from the proxy alone and is checked against `go.sum` or Go's checksum database, and `GOPROXY=off` turns any download during the compile into a build error. With cgo off, neither the search nor the build runs code from a module, so no further sandboxing is needed.
- The build user has no access to `/var/lib/visitor/` and no login shell, and the service user cannot write to the binary or the build directories.

### Alerts

An alert appears as a code in `/healthz` and as a sentence in a banner on every Administrator page. The page that shows what an alert is about brings it up to date itself, so that no page says that all is in order below a banner of the last minute. The service log gets a line for each change, `an alert was raised` as an error and `an alert was cleared` as information, with the code in the field `alert`; where the service knows the cause, a line of its own names it. After a start, each alert that still stands is raised and logged again, and one that ended with the restart gets no line. Each change to the list is emailed to the alerts address while email is on ("Notifications"). A container that is down sends neither a line nor an email, so a monitor can watch `/healthz` without a code change. The alerts of the four destinations (`mail_failed`, `teams_failed`, `syslog_failed`, `sharepoint_failed`) are stored while raised, and `mail_refused` follows from the stored list of addresses, so a restart clears none of them.

The service raises `disk_low` while less than 500 MB is free on the disk that holds the database. It measures the disk every minute, except during an update run, whose builds take up to 2 GB for some minutes. A service that starts during a run therefore raises the alert only after it, and until then the alert counts as cleared. On a full disk every check-in and every sign-in is refused, while `/healthz`, which writes nothing, still answers with 200.

## Operations

- **Provisioning.** `deploy/provision/` is one idempotent script (a second run changes nothing) that turns an empty Alpine container, which uses the host's clock, into a working kiosk. It installs the files of an optional root-only seed folder (a certificate and its key, the settings file, another repository's address, a deploy key), and creates a self-signed certificate if none was provided. Its first run records the repository it was cloned from as the one the kiosk follows; a later run changes that only from the seed folder, and says so when its clone came from another repository. Last, it runs the update script once, which builds the first release as it builds every later one, then the web server, and, like every later run, adds what root's crontab lacks: the root job, and the repair with the container's start. A web server that cannot be built then does not stop it: Alpine's serves until a later run has built one.
- **Rebuild.** Provision a container from the empty template, set the password of the first account with a setup code, restore the newest snapshot (users and kiosks included), and configure again the settings stored outside the database ("Configuration"; `deploy/README.md` lists them). Visits recorded after the snapshot are lost, unless the old container's disk is still readable: then its `/var/lib/visitor/` replaces the new one's (`deploy/README.md` has the steps).
- **Logging.** The service log is `/var/log/visitor/visitor.log`, rotated daily after 02:00 to a file named for that day, compressed a day later, and deleted by the root job once past the log retention period. Its lines hold time, level, request id, route, status, duration, kiosk id or user id, visit id, and `refresh` for a page that refreshed itself. A handler that panics answers with status 500 and logs an error with the stack. The web server logs no request, not even a failed one; `/var/log/caddy/caddy.log` holds only what Caddy reports about itself.
- **Retention.** The scheduler purges `visitor_detail` rows older than the configured period within a minute of a row passing it or of the period being shortened, at most 500 visits a minute. A purged visit's details still exist: in each weekday's snapshot until the next successful snapshot on that weekday replaces it, which is seven more days while scheduled backups run and succeed, and without limit once they are turned off or while they fail; in a safety copy for up to seven days; in any file an Administrator downloaded; as name and company in the mailbox of everyone notified of the visit; in full in the SharePoint visitor log while the tenant keeps the item; and at the backup destination while it keeps its own history. The documented retention period has to account for the longest of these.
- **Export.** The CSV export for a date range (all sites for an Administrator, the Host's own sites for a Host) is the visitor and physical access evidence an assessment requires. It is formatted from one read of the record and sent with its length, so that a download cut short cannot pass for a complete file. Its log line records the rows selected (`exported`), the rows the connection accepted in full (`written`) and, when it stopped early, why (`stopped`).
- **Tablet replacement.** Revoke the old kiosk and enroll the new one; no part of the record is stored on the tablet.
- **Certificate.** The organization's own certificate authority issues it, and the TLS Certificate page imports it in whatever files the authority or Windows produced, or generates the key and the CSR so that the key never leaves the kiosk. Its key is RSA of 2,048 bits or more, or ECDSA on P-256 or P-384; any other is rejected. Renewal is the same import. A kiosk with a public hostname can use Let's Encrypt instead ("Host and process", `deploy/README.md`).

## Performance requirements

The workload is a handful of visits per hour, so the targets aim for a kiosk that feels instant on a modest tablet and a service that stays small.

| Budget | Target |
| --- | --- |
| Kiosk first load, total transfer | Under 100 KB compressed, with a site's full list of 1,000 suggested names in the page |
| Kiosk screen-to-screen transition | Instant, with no network request between screens |
| Requests per load of the kiosk page | 4 or fewer, including the favicon |
| Server handler time, 99th percentile | Under 50 ms |
| Service memory at idle | Under 50 MB resident |
| Cold start to healthy | Under 2 seconds, however many visits the record holds |
| Release binary | Under 30 MB |

The first-load size and request count exclude files uploaded by an Administrator: the logo and the background are requested after the page renders, and the browser caches them permanently.

How to meet them (**must**):

- Static assets are embedded in the binary and served under `/static/{version}/` with `Cache-Control: public, max-age=31536000, immutable`. A new release busts the cache without a hashing step or build tooling. The stylesheet is the one asset an Administrator can change, and it is served the same way under `/look/{look}/`.
- HTML is served `no-store`.
- Caddy handles compression and HTTP/2; the Go service does neither. HTTP/3 is off by default: Chrome does not use it with a certificate from a private root, and enabling it would open UDP 443 for no benefit.
- The check enforces the handler time, the time of the store's own methods (`TestStoreTimeBudget`) and the binary size as absolute budgets, with no stored baselines.
- A search of the service log is outside the handler time, whether by text, by level or by date: it reads every line of the dates chosen, about a thousand in a millisecond. So is the Auditing page while lines wait for the collector, which it counts. The Service Log page, as it opens, reads the newest files only until it has the 500 lines that it lists; the check holds it to the handler time with a log in which nine lines of ten are refreshes.
- The check holds the query plan of every hot path (`TestHotPathPlans`): a plan that scans a table it should search, or sorts what an index already orders, fails it. The plans are the same on a fresh database and on one the Optimize task has analyzed.

How they are measured (not part of the check: the builder is shared, and the numbers need a person to read them):

- The store's benchmarks cover each workload: the kiosk's requests, the Dashboard and the visit lists, accounts and directories, the scheduler's minute, and the long reads (the export, Verify, a snapshot, a restore), on a fixture of a chosen number of visits.
- `BenchmarkExport` (internal/admin) measures the export over a real connection at 20, 5,000 and 100,000 visits: first and last byte, CPU, peak heap, and the return after a client leaves. `BenchmarkStaffPages` measures the staff pages that grow with their data (the Users page at 100 Hosts and 50 sites, a saved row, the Dashboard, Visits, Expected Guests, Updates), with their sizes.
- The contention suite (build tag `contention`, `TestContention`) runs the tablets beside the health route's write probe, spread and in a burst, and nine scenarios of tablets and staff against one store, from a single client to a stress load and the tablets beside each long staff task, and reports each kind of request's percentiles, the failures and timeouts, the waits of both connection pools, the peak heap and the size of the file and its log.
- `scripts/lab/bench` compares a base revision with the working tree: both run alternately, three times each, and `scripts/lab/benchcmp` reports the medians, their spread and a Mann-Whitney test. A change counts only when it is significant, which three runs can show only by every run of one side lying beyond every run of the other, and larger than 5%, about three times the largest difference measured between two runs of the same code.

## Repository and testing

One repository holds the service, the frontend (`web/`), the migrations (`migrations/`), the deployment scripts (`deploy/`) and the check, release and lab scripts (`scripts/`), so one commit describes the whole system. Each package under `internal/` states its job in its package comment.

Code standards (**must**):

- Packages are small, each with one clear job.
- Errors are wrapped with context and handled once. No panics outside `main`, except to cut off a download that fails midway. No global mutable state.
- Every exported identifier has a doc comment. Comments explain why, not what.
- Handlers depend on small interfaces, so tests run against a real in-memory or temp-file SQLite database, not mocks.
- Shell scripts are POSIX `sh`, pass `shellcheck`, and start with `set -eu`.
- No em dashes or en dashes anywhere: code, comments, templates, guest-facing text or documentation.
- Dependencies point one way. `cmd/visitor/rules_test.go` lists every package with exactly what it imports, so an added or dropped import changes the list; a new package gets its rules there. It also enforces the dependency budget for `go.mod` and these rules:
  - `visit`, the domain, does no I/O. `brand` and `atomicfile` import nothing.
  - `store` is the only importer of the SQLite driver, `auth` of the OIDC and LDAP modules, and `certs` of the PKCS #12 module.
  - `os/exec` is restricted to `backup`, `acme` and `caddy`, the packages that start another program (the backup transfer, lego, the go command), `apply`, the root job, and `browsertest`, which starts the test browsers.
  - `kiosk` (the guest handlers) and `admin` (the staff handlers) never import each other; each reaches the store through its own small interface, which lists every operation it can perform on the record. `cmd/visitor` is the only place that wires concrete types together.
- The test doubles, the browser driver and the migrated test database (`oidctest`, `ldaptest`, `smtptest`, `syslogtest`, `m365test`, `browsertest`, `storetest`) are never compiled into the binary.

Done means demonstrated (**must**): a requirement in this guide is met only when a test or a step of the end-to-end run demonstrates it, not when its code exists. Tests are named for what they prove, and run against the real component, or a test server that speaks its protocol, wherever it fits: a real SQLite file, headless Chromium for the two page scripts and Firefox besides for the staff pages', the root job in a container simulated with folders. These must stay proven:

- every route, with its negative cases, and every staff route as each role, as a disabled user and as an unauthenticated user;
- the canonical serializer against its golden vectors, the triggers, and each problem Verify detects;
- each sign-in source, the attempt limits, the first account and its setup code, and the second factor against the RFC 6238 test vectors;
- one rejected restore upload for each validation check, then an accepted restore and a reset;
- an upgrade from version N-1 to N and a rollback, and a database of every release that changed what one holds, updated in place and restored from a backup, with the chain verified each time;
- a purge, by searching the bytes of the database file and its write-ahead log for the purged name;
- the handler budget, timed against a record of 5,000 visits;
- every certificate file format, with fixtures that the tests generate and never commit;
- a message compared byte for byte, the HTML of every letter checked against its rules, and each delivery method with the errors its server returns;
- notification routing: each rule that decides whom an arrival is for, a delivery method that fails and recovers, email turned off and on, and a restore;
- both pages' scripts, run in Chromium, the staff pages' also in Firefox, and each script's line budget;
- the deployment itself, by the end-to-end run below.

What no lab can demonstrate is listed in `docs/DECISIONS.md` under "What the lab cannot show", and what an organization settles before production under "Before production". The code waits for none of them.

## Lab test harness

The harness uses API access to a lab Proxmox host to create, test and destroy containers, and works in each over SSH with a throwaway key. All building and testing happens there, so the workstation needs only git, a POSIX shell, SSH and curl.

| Command | What it does |
| --- | --- |
| `scripts/lab/go` | Runs one Go command in the builder. `go fmt` and `go mod tidy` copy the files they change back |
| `scripts/lab/run` | Runs one shell command in the builder and copies nothing back |
| `scripts/lab/check` | The whole quality gate (`scripts/check.sh`), in the Debian builder with the Go release that `go.mod` names. About a minute |
| `scripts/lab/mutate` | Plants faults one at a time and lists those no test notices; with `-since COMMIT`, only in the lines changed since that commit. Not part of the check |
| `scripts/lab/bench` | Compares the benchmarks of the store, or of another package (`-pkg`), with HEAD (or `-base REV`), as "Performance requirements" describes. Keeps no baseline. Not part of the check |
| `scripts/lab/e2e` | The end-to-end run, in fresh Alpine containers. About 10 minutes |
| `scripts/lab/advisories` | Scans the whole stack for published advisories, as "Releasing" describes. About half a minute |
| `scripts/lab/show` | Keeps one kiosk running the working tree's build, updated by its own update run, and prints its address; `--new` replaces it |
| `scripts/lab/reap` | Destroys harness containers older than 24 hours; with `--all`, all of them and the lab's templates, which the next command makes again |

The end-to-end run provisions each kiosk from an empty template with the script an operator runs. The builder stands in for GitHub, Go's module proxy, a certificate authority, Entra ID and its tenant, Active Directory over LDAPS, a mail server over STARTTLS and a syslog collector over TLS; a second container provides an SSH account, an SMB share that requires encryption, an ACME authority and a DNS server. `scripts/lab/driver` acts as a staff browser and a lobby tablet, and judges an action by its status and by which slot holds the notice. Seven scenarios run in parallel, each on its own kiosk: updates, rebuilds, the web server's builds, a day of work, the web server's pages, a restore, and a kiosk from a clone alone. Together they show:

1. **Updates:** an upgrade from the previous release by its own update run; a broken tag, built with a module's newer release, rolled back after a kill, tried again with its own modules and then skipped, with the alert raised; a tag not on `main` ignored; Alpine's web server, put back by the operator's guide, restarted once an upgrade has replaced its program, and the kiosk's own built and put in its place by the same run; and a fixed tag deployed from the Updates page, with the web server left as it is, and the alert cleared.
2. **Rebuilds of the running release:** with a module's newer release; on a change of Go version, rolled back with newer modules that stop the service and done with those it has, one of which was emptied on the disk, the failed ones not tried again; in the same run, the web server built again for a newer release of a module that it alone has; with the release's own once the running build is recorded as failed; and newest modules that do not compile, a module that Go's checksum database does not know, and a proxy that does not answer, each leaving the running release.
3. **The web server's builds:** FIPS mode turned on with the program that the previous release had built, over TLS 1.2, TLS 1.3 and HTTP/3; a build that does not start, left by a run that was cut short, rolled back; a release of Caddy named by an update check and then installed alone, with the service neither built nor restarted; a run that then changes nothing; FIPS mode in force after each of these and after a restart of the container, which starts no run, and ended by removing the request file and on the page; and the kiosk taken back to the previous release by the operator's guide, whose own update run then installs the working tree again.
4. **A move to an older processor:** the start of the container there building both programs again, of which neither starts, with the modules they have and no proxy; and, back on the newer one, an update check that offers both built again for it.
5. **A visit and the transport:** a check-in and a check-out over HTTPS with the chain verified; TLS 1.3 only, the HTTP redirect, no forged client address accepted, no secret readable and no log writable by the service's user, nothing listening except Caddy.
6. **Staff:** the first account's setup code, on a new kiosk and as recovery, its password from the form of a reset, and the forced change of the password that an earlier release gave it; Microsoft 365 with a certificate the kiosk generated; both directories, one account per person; a Host refused another site.
7. **Notifications:** by SMTP, through Microsoft 365 and in Teams, to each kind of recipient, the alerts address included.
8. **The logs:** forwarded over TLS to a collector that has a private authority's certificate and requires the kiosk's, every line in order through an outage with restarts and rotations; and deleted past the period chosen on the Settings page, which is 90 days on a new installation.
9. **The visitor log:** an item within a minute of a check-in, updated after the check-out.
10. **The web server's pages:** settings and certificates from the staff pages applied by root's job; a change to FIPS mode and to a hybrid key exchange alone that nobody confirms, undone, for which an update run waits; a configuration that the previous release generated brought up to date; invalid files that a compromised service could offer refused; a certificate ordered from an ACME authority by DNS-01, and a test order by HTTP-01.
11. **Backup and rebuild:** a snapshot over SSH and SMB, a new kiosk restored from it, and the chain verified against the head recorded on the first.
12. **Idempotence and the budgets:** a second provisioning run changes nothing; a reset; idle memory and cold start within their budgets.
13. **Setup as the README describes:** from a clone alone, with no key, certificate or settings, in the memory and on the smallest disk that the README names, and with the modules that the real proxy gives; Alpine's package of Caddy, installed again, taking nothing over; and the builder making both programs again, bit for bit, from what their folders name.

Guardrails (**must**):

- Lab settings come from `.env.lab`, in `.gitignore`; nothing about the lab is committed. Lab runs never use production secrets.
- The scripts refuse to run unless the API host is the one the file allows and its certificate has the recorded fingerprint. Production Proxmox clusters are never a target.
- Every container the harness creates has the tag `visitor-kiosk-lab` and a VMID inside the configured range, and the scripts refuse to stop, modify or destroy anything that lacks either: the lab has no resource pools and its token is not limited to these containers, so this check is the only safeguard.
- A harness command stops, and creates nothing, when it cannot read the node's list of containers or the configuration of a container in its range, or when a container there is still being created.
- The end-to-end run destroys what it created on exit, also on failure or interrupt. A run ended without its exit leaves a record of its containers, which the next run destroys first, but only a container with the harness's tag and the recorded role in its description, never the builder or the kept kiosk.
- Two containers persist between runs: the builder and the kiosk that `show` keeps. `reap` removes both once a day old, and the next run recreates them, the kiosk with an empty record.
- The harness makes its own two templates from the newest official ones in the lab host's index, verified against the checksums there: the builder's is Debian's unchanged, and the kiosks' is Alpine's plus an SSH server, which the official one lacks, and the DHCP setting below. Their names carry the harness's tag, and the scripts remove no other file from the template storage. A production kiosk is built from the official template.
- Every lab container has a MAC address derived from its VMID, by which alone the template's DHCP client asks for its lease, so a VMID keeps one lease however often it is recreated.
- The harness commands take turns, across all working trees of the clone.
- Before every run the builder ends what an interrupted command left running, empties its temporary folders and, when less than 2 GB of its disk is free, Go's build and module caches; a run that still lacks room stops before it builds anything. Once a day it takes Debian's newest packages and the newest patch release of Go.
- Every command sends the builder exactly the tree that names its records, so no file of an earlier tree stays in `/src`, and an ignored file never leaves the workstation.
- `scripts/lab/check` runs before any commit that changes code; `scripts/lab/e2e` before any commit that changes `deploy/`, `internal/caddy`, `internal/apply`, `internal/system/policy.go`, the lab driver or the run itself, and after a change to page text or markup that `scripts/lab/driver` or `scripts/lab/e2e` reads; `scripts/lab/show` after every commit.
