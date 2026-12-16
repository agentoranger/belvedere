# Belvedere: mission and design guide

Belvedere is a visitor check-in kiosk. Self-hosted guest management. At your service.

## Mission statement

Every guest who walks through the door is welcomed in under a minute, shown plainly what we ask them to keep confidential, and can trust that their information is handled with care.

The organization gets a tamper-evident record of who visited, when, who hosted them, and exactly what they agreed to.

The system that does this is small enough for one person to understand completely, and it keeps itself current and secure without hands-on maintenance.

## How to use this guide

This guide states the current design as one clean statement: a change is written in where it belongs, as if it had always been there. Requirements marked **must** are binding. Where it says **verify**, confirm the mechanism against current upstream documentation or source before relying on it. If a requirement conflicts with what upstream supports, stop and raise it instead of working around it.

The guide holds what the code cannot say for itself: the purpose, the boundaries, the choices, and what has to stay true. It does not repeat what the code states and a test holds. The schema is `migrations/`, the staff routes are one table in `internal/admin`, the update run's steps are its script, and each package says in its own comment what it is for.

`docs/DECISIONS.md` holds the reasons: what was chosen over what, the trade-offs accepted, what was left out, and what is to settle before production. A **must** is never weakened without an entry there. `README.md` has the setup, `deploy/README.md` is the operator's reference, and `CLAUDE.md` repeats the rules that apply to every change.

## Scope and principles

Version 1 covers check-in, NDA acceptance, check-out, expected guests, and staff pages for lookup, export, backups and administration, across an organization's sites from one instance. Staff are Administrators, who reach everything, or Hosts, who reach the visits of the sites assigned to them. They sign in through Entra ID, through Active Directory, or with a local account.

Out of scope for version 1: offline queuing, badge printing, photo capture, invitations sent to a guest, SAML, and any native Android code.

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

The container follows Alpine's `latest-stable` and takes Go, Caddy and git from its packages, so new releases of each arrive without intervention. `go.mod` declares `go 1.27`, the oldest Go the code needs. Rules that follow (**must**):

- The binary embeds the time zone database (`import _ "time/tzdata"`): Alpine installs none, and a site's midnight needs its zone.
- `modernc.org/sqlite` requires the exact `modernc.org/libc` its own `go.mod` pins. `libc` is never updated on its own, and Dependabot is told to leave it alone.
- `staticcheck` and `govulncheck` are `tool` dependencies in `go.mod`, vendored, and run with `go tool`.
- The race detector needs glibc, so the tests run in a Debian container of the lab and never on Alpine.

## Architecture

A tablet in kiosk mode loads a web app from one unprivileged Alpine LXC container. Caddy terminates TLS and proxies to a single Go binary that owns all logic and a SQLite database. Nothing of the record is stored on the tablet: its browser keeps the tablet's enrollment, a cookie and a key, and nothing else. The sites share the one instance; each tablet is enrolled to a site, and every record carries that site code.

| Component | Choice | Notes |
| --- | --- | --- |
| Tablet | Android, locked to one URL in a kiosk browser | Managed and updated by MDM. No app code on the device. |
| Container | Unprivileged Alpine LXC on a Proxmox host | A host name of its own. 2 vCPU, 1 GB RAM, 4 GB disk: the build that runs inside it sets the size, and the service itself holds about 20 MB. |
| TLS and proxy | Caddy from the Alpine package repository | Stock build, no plugins, so `apk` can update it. Listens on 443, redirects 80. |
| Service | One static Go binary, `CGO_ENABLED=0`, assets embedded | A dedicated non-root user under OpenRC's `supervise-daemon`, on a Unix socket only Caddy can reach. |
| Database | SQLite, WAL mode, `STRICT` tables | One file in `/var/lib/visitor/`. |
| Kiosk frontend | Hand-written HTML, CSS and JavaScript | Rendered with `html/template`. No framework, bundler, CDN or web font. |
| Staff frontend | Same binary, route tree `/admin` | Two roles and three sign-in sources. |

### Service rules (**must**)

- Route with the standard `ServeMux` method and path patterns. Log with `log/slog` in JSON to stdout.
- Use the newest standard library API that Go 1.27 offers in place of hand-rolled or third-party code: `http.CrossOriginProtection`, `os.Root`, `crypto/rand.Text` for tokens, `signal.NotifyContext`, `sync.WaitGroup.Go`, `slices` and `maps`, and `testing/synctest` for anything time-dependent.
- Pass `context.Context` as the first argument through every request path and every database call.
- Open the database twice through `database/sql`: one handle capped at a single connection for writes, whose transactions begin immediate, and one read-only pool.
- SQLite runs with `journal_mode=WAL`, `foreign_keys=ON`, `secure_delete=ON` and the kiosk's own `application_id`, none of which is a choice. `synchronous` is FULL, the lock wait 5 seconds, and the page cache and checkpoint size SQLite's own. Those four an Administrator may tune on the Database page, within fixed values that leave `synchronous=OFF` out, and they hold from the next start.
- One in-process scheduler runs all periodic work. Every job is written as "bring the state up to now", is safe to run twice, and runs once at startup, so a job missed while the service was down is caught up with no extra code. A job that fails, a panic included, is logged and run again a minute later, and stops neither the jobs after it nor the service. The jobs that ask another computer, which can take as long as it does not answer, run after the ones that do not.
- Security headers are set in one Go middleware, not in Caddy, so they are tested with the handlers.
- The server sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` and `MaxHeaderBytes`, and wraps every request body in `http.MaxBytesReader`.
- On SIGTERM it stops accepting, drains requests in flight, checkpoints the WAL and closes the database.
- Startup is the only code that opens the database. It applies a pending restore or reset, then the migrations, then verifies the chain, and only then serves.
- What an Administrator sets in the database is read through one package, `internal/settings`, and holds from the next request with no restart. Nothing of it is required to start: an installation with nothing set serves its staff pages and says on them what is undecided.
- `/healthz` is the one status route: 200 while the process is up and the database is writable, 503 otherwise. Its JSON carries `status`, `version` (the build's tag and commit), `nda` (the id of the current text), `look` (the name of the stylesheets, which changes with the build and with everything an Administrator can put on a page), and `alerts`, a list of fixed codes: `chain_broken`, `update_failed`, `certificate_expiring`, `backup_failed`, `default_password`, `directory_failed`, `m365_certificate_expiring`, `mail_failed`, `teams_failed`, `syslog_failed`, `sharepoint_failed`. It returns no visitor data.

### Frontend rules (**must**)

The browsers that matter are Chrome on the managed tablet and a desktop browser for staff, each in a version its maker still updates: on the tablet Chrome 137 or newer, on Android 10 or newer, and for staff Chrome, Edge or Firefox. Write for those and nothing older.

- Plain ES modules, modern CSS (custom properties, nesting, logical properties, `dvh` units), and the system font stack. No transpiling, no polyfills, no inline script or style, and no vendor prefix but the tablet's `-webkit-tap-highlight-color`, which no standard property replaces.
- Screen changes use the View Transitions API and respect `prefers-reduced-motion`. Hidden screens are `inert`. Network calls use `fetch` with `AbortSignal.timeout`, but for a staff page's post, which the server's own deadlines end.
- Inputs set `inputmode`, `autocapitalize` and `enterkeyhint`, and `autocomplete="off"`. No visitor data is written to browser storage.
- Touch targets are at least 48 px, contrast meets WCAG AA, and layout works in both orientations.
- Each page's JavaScript is one module with a budget of lines of code: 320 for the kiosk page, 110 for the staff pages, and 50 for the page a device gets before it is enrolled, which keeps the tablet's key. Comment lines and blank lines are not counted, and no line is wider than 100 characters. A test holds each script to its budget and to the width. If a script outgrows its budget, the design is wrong.
- **Staff pages are whole without JavaScript.** They are server-rendered forms and tables, and the server knows one kind of answer: every change is a form's post, answered by a whole page. No route serves a part of a page.
- **One module, `web/static/admin.js`, adds what a form cannot do,** each asked for by an attribute: `data-live` (an element that renews itself every so many seconds, and with `data-tail` one whose text only grows), `data-confirm` (a question before a button that cannot be taken back, in the layout's one `dialog`), `data-copy` (a button that copies a value), `data-guard` (a form that asks before its changes are left behind), `data-now` (a form sent as soon as a field of it changes, whose button shows only where no script runs).
- **A post is answered where the page stands.** The module sends a post as the form would and makes the page that asked into the page that answers. What is the same is not touched, so the page keeps its place, a button the cursor, and another form what was typed into it. A form that was typed into and comes back different is replaced whole. A new look's stylesheet is added before the old one goes. A post that would leave a guarded form's changes behind, a search and a link are left to the browser. When no answer comes, the page is loaded again.
- **Every action is answered one way: by its page, with one notice.** The notice says what was done, or what is wrong, and the layout prints it: no page has one of its own, and no action leads away without a word. It has its place whether it says anything or not, so a page is built the same before and after. It lies over the top corner of the window, outside the page's flow: nothing moves when it appears. It goes by itself after 15 seconds, which wait while the pointer rests on it. On a page shown to someone who is not signed in it stands in the page instead, between the title and the form, and stays: a refused sign-in is read where it is looked for. An action is said once: where a page has a notice it adds no line of its own about the same action. What a save learned by trying the sign-in sources and what a certificate's checks noted are part of the notice, and a change that waits for the web server is followed by the page without a word. A save that found a sign-in source wrong is stored and answered as a problem. What has to stay until it is read is said inside the page: a Verify report, what an integrity check found, that no NDA text is published. What has no page to be said on is one statement on a page of its own: not allowed, a visit that does not exist, a restart under way.
- **A notice is short, and in the words other software uses.** What was done reads as its subject and what happened to it: Settings saved, Kiosk revoked, Backup complete. What is wrong names the field as its label does and says what to enter or to do: must be, is required, Incorrect, Unknown, not found. A second sentence is there only for what happens next: Kiosks update within one minute, The web server restarts within one minute. A notice fits one line of the corner it lies over where it can, and two otherwise. What says the same thing has the same words on every page.
- **What a staff page says stands on one line.** A column's heading, a cell, a label, a term of a list, a tag and a button never break: the stylesheet holds them to one line, and a table wider than its card scrolls sideways. Help text is a sentence to a line, written to fit the line it stands on in a window 1,366 pixels wide: some 60 characters in a card of half the width, 95 under a form and 135 across a card. What does not fit is shortened, or its second sentence gets a line of its own. A label is the setting's name alone, and its limit is help text. What may run on is what the page does not word: a notice, a purpose a guest typed, an agreement's text, and a hash beside four other columns.
- **The staff pages are written as an administrator's product is (must).** Plain, impersonal and in the present tense: no first person, no figure of speech, and no account of how a thing came to be. A page opens with one sentence that says what it configures. A label names a setting by the term its field has in other products: Hostname, Port, Username, Bind DN, Bind password, Base DN, CA certificate, Directory (tenant) ID, Application (client) ID, Site URL. A field that may stay empty says (optional) in its label, and a default is given as Default: n. Help text under a field is brief, a subject to a paragraph: what the value is, then its limit or its consequence. A list of three or more takes a comma before its last item. A button is a verb and its object: Save, Generate certificate, Send test email, Test connection, Restore defaults. A feature is enabled or disabled, a certificate is generated, a directory is synchronized, a person is notified, and a list that holds nothing says so in one line. The product is called by its name, the computer it runs on is the server, and the process is the service. A warning says what is at risk and what to do about it. The messages the service sends are written the same way: the test email, the two a host gets of a guest, the alert emails and the Teams notifications.
- **The TLS Certificate page speaks in PKI's established terms.** Subject, Subject Alternative Names, Issuer, Validity Period, Public Key, Signature Algorithm, Certificate Chain, OCSP Stapling. A certificate is imported, validated and installed; a CSR and a self-signed certificate are generated; a CSR is discarded. A key is a private key or a public key, never just a key, and what a certificate is for is hostnames and IP addresses. A section's heading is in title case, a label and a button in sentence case. A value says which state holds: expired, not valid before a day, days remaining; enabled, unavailable with what it requires, not applicable. The page's notices and what the certificate's checks refuse use the same terms.
- **The staff pages use one set of terms and two forms of a date.** A person who visits is a guest. What a guest checks in at, and what an Administrator registers and revokes, is a kiosk; the thing it runs on is a device. A guest entered ahead is an expected guest, registered by a Host for a visit date, and the employee a guest visits is that guest's host, in the form, the lists, the export and the messages. What a guest's visits are kept in is the visit log, a signed-in person's second step is two-factor authentication with a verification code, and what a kiosk is dressed in is a theme. Check-in and check-out are the nouns, check in and check out the verbs, and the question's subject is a U.S. person. A visit's status is one of On site, Checked out, Closed by staff and Closed by system, named by one function for the Dashboard, Visits, the visit record and the export; a guest entered ahead reads Expected. A page's title, a navigation entry and a section's heading are in title case; a button, a link, a label, a column's heading and a status are in sentence case, and a count names one guest or several. A day reads `Dec 13, 2026` and a moment `Dec 13, 2026, 12:37:02 AM EST` in its site's zone: one layout each, the second built from the first, for every staff page. The Updates page's next scheduled run names its weekday, as the schedule does, and the Sites page's clock is a time of day. A list that has no room for the moment has its part: the Dashboard's list reads a visit of today by its time of day and an earlier one by its day, and the Users list a last sign-in by its day. The guest's own page keeps its own words.
- **A live element is the page itself,** asked for again at its own address. Once nothing on a page is live, the whole page is renewed. A page of another release is loaded by the browser, with that release's script. Without script, the Updates page reloads itself every other second while a run goes.
- **The stylesheets name no color.** Every color, corner and shadow is a custom property of the theme, which the server writes in front of the stylesheet it serves. A theme is a palette of ink, accent and surface for light and one for dark, the corners, and how the icons are drawn; everything else is mixed from the three colors on the server. Quiet text and the edge of a field are mixed to a contrast and not to a share: quiet text has 4.5 on everything it lies on, a field's edge 3 beside it, and the red, the green and the amber of a state 4.5 on the surface and on their own soft ground. Which palette a page uses is the mode (light, dark, or follow the device), a setting beside the theme that no theme changes. The pages shown to someone who is not signed in, and the page that enrolls a tablet, are the one exception to the palette: they wear the application's own colors on every installation, in the mode and with the corners an Administrator chose. A new installation has the first ready-made theme, light. A palette whose ink has a contrast under 4.5 on its surface, or whose accent has one under 3, is refused.
- **Icons come from one library,** `web/icons/desk.svg`, written into the page as inline SVG by the template function `icon` and drawn in the theme. An icon says nothing to a screen reader: the words beside it do. `docs/icons/` describes the library.
- **The application is named Belvedere, and the Go code writes the name a person reads once,** in `internal/brand`. It is what a page says where no organization's name is set, what an authenticator app files a second factor under, the subject of a self-signed certificate made without a hostname, and what a refusal calls the application. The service script and provisioning write it for the container. What an installed kiosk depends on has names of its own: the binary `visitor`, its account, its paths, its settings and its backup files.
- **The application's logo is shown as it was drawn.** The logo, a penguin beside the name, stands at the head of the staff navigation, with the organization's name under it, and on the page that enrolls a tablet. The mark, the penguin alone, is the browser's icon of every page. Nothing of the theme is applied to either. Each has a drawing for a light ground and one for a dark ground: a look held to a mode shows its own, and a look that follows the device leaves the choice to the device, as with the organization's logo. One template draws both for every page. The page a guest uses carries the organization's logo and none of the application's, and the attention page, which a guest may meet, carries neither. `docs/brand/` describes the files.
- **Whoever is not signed in sees the application's picture beside the page.** The window is two halves. On the left is the page: the organization's name, the page's title and what the page holds, at most a form's width, in the middle of its half, with no card around it. On the right is the picture, a bridge at sunset under the logo and the line At your service, the same in every look. The page beside it is drawn in the application's own colors, navy on a light ground and pale blue on a dark one, whatever the installation's theme; the mode and the corners are the installation's. All of it shows, as large as its half allows and in the middle of it, on its own ground. In a window under 880 pixels wide, or 560 pixels high or lower, the picture is not shown: the logo stands over the page, which begins at the top. The page shows the logo nowhere else, since the picture bears it.

## Guest flow

The kiosk page is one HTML document holding all six screens. A typed check-in passes four of them with no network request between them, and the whole visit is sent in one request at the end. Check-in should take under 60 seconds, not counting time spent reading the NDA.

1. **Welcome.** Check in, or Check out. Above them the organization's logo where one was uploaded, else the words of welcome, and a welcome message where one is set. Behind every screen lies the background an Administrator chose: none, a solid color, a picture, or a silent looping video.
2. **About you.** Full name, company, email (optional), who you are visiting, purpose of visit, and US person status. A guest who is expected taps I am expected in place of typing, and one whose host answered the US person question ahead goes from the name straight to the agreement.
3. **Agreement.** Under a heading an Administrator can set, the current NDA text, with the guest's name and company beneath it and one large I agree button, which enables once the end of the text has been on screen. No typing and no signature.
4. **Done.** A thank-you that names the host and resets to Welcome after 10 seconds.

Kiosk behavior (**must**):

- **Idle reset.** A screen with entered data resets to Welcome after 60 seconds without a touch or a scroll, so the next guest never sees the last one's details. The Agreement screen allows 5 minutes, because a careful reader touches nothing.
- **Staying current.** The page polls `/healthz`. Idle on Welcome, it reloads when the build, the look or the NDA id differs from what it shows, and when it is an hour old. While a guest is partway through, a new NDA text is brought into the page in place, so the guest keeps what they typed; a guest at the agreement is told it was updated and reads it to its end again. A new text shows within half a minute.
- **Suggested names.** The names suggested for who you are visiting are a `datalist` in the page, filtered by the browser with no script and no request: the site's people, who are those of the directory groups chosen for the kiosk's site and the Hosts assigned to it, by display name alone, 1,000 at most. The record keeps the field's text, picked or typed.
- **I am expected** lists today's expected guests of the site by first name and last initial. Tapping one fetches that guest's name, company, host and purpose and fills the form. The guest answers the US person question and agrees. Where the host answered that question ahead, the guest is not asked it: the tap leads straight to the agreement, with Back to the form for a correction. The tablet is told that there is an answer and never what it is. Anyone in the lobby can tap a name and see those four fields.
- **In front of the kiosk page.** Until an NDA text is published, `GET /` shows an enrolled tablet a neutral "this kiosk needs attention" page in the installation's look, which asks again each minute. A device that is not enrolled gets the page that enrolls it, which is the application's own: its logo, its colors, the field for the one-time code, and a line that sends a guest who meets it to the host or the front desk. A browser that holds a tablet's key and lost its cookie gets the cookie back from that page by itself, and the kiosk page comes up.
- **One window.** A tablet that lies on its side in a browser's tab leaves the page some 1,280 by 620 pixels. Every screen is whole in them, and nothing is scrolled but the agreement's text and a list of names longer than the window. About you is two fields wide there, with I am expected beside its title and the US person question and its two answers on one line, and one field wide in a window too narrow for two. The site's code lies in the window's corner.
- **Wording** is warm, direct, and free of legal throat-clearing outside the NDA itself.

### Check in

The kiosk makes the visit id with `crypto.randomUUID()` and sends the visit as `PUT /api/visits/{id}`. The id is the visit's key, so the request is idempotent by construction: a retry finds the visit stored, gets the same answer, and changes nothing. The answer holds only what the request itself sent, so another visit's id tells its sender nothing. There is no idempotency header, column or lookup.

The request names the NDA version the guest was shown. The server refuses one that is not current, and the kiosk brings in the new text, so nobody agrees to a text that has been replaced.

Tapping I agree is the acceptance. The check-in event records the NDA version, the server's time, the site, the kiosk, and a digest of the visit's details, which commits the record to the name and company exactly as the Agreement screen showed them. The record view says it in plain words: "Jane Doe of Acme agreed to NDA version 3 at NYC".

### Check out

Check out is two taps and under five seconds: tap Check out, tap your name.

- The list shows today's open visits of the site as large buttons, most recent first, by first name and last initial. Two that share a label also show their check-in time. With more than 12, a search box filters the list.
- The list never shows a company, a host or a full last name. Anyone in the lobby can check out a visit that is open today.
- Tapping a name checks out at once. The Done screen offers Undo for 5 seconds; the server accepts it only from the same kiosk within 15 seconds, as a `check_out_undone` event.
- A Host or an Administrator can close an open visit from the staff pages, as a `staff_check_out` event, and the log names who did it.
- A visit still open at midnight in its site's time zone, or when its site is removed, is closed by the service with an `auto_close` event. Reports and exports show these as closed by the system and a staff check-out as closed by staff, never as a guest's check-out.

### Expected guests

A Host enters a guest ahead of the visit: site, day, name, company, the person visited and purpose, and where the Host knows them the guest's email address and the answer to the US person question. Nothing is sent to the guest. On that day the guest finds their name on the tablet, and the check-in that follows is a check-in like any other.

- An expected guest is not part of the record and is not in the chain. It is a form filled in early, and until it is used it can be removed and entered anew.
- The person visited is chosen from the site's people. The form offers each by name and, beside it, their user principal name or else their address, which tells two people of one name apart, in a `datalist` that the browser filters with no script. The entry keeps who was chosen as they were then: the name, the address, the user principal name and the object ID in Entra ID. The record keeps the name, as it does of a name a guest types at the tablet. Words that are nobody's of the site's people are kept as a name, and a name that two of them have is refused until one is chosen. The form offers the people of every site of the Host's, and the words it offers for a person of another site than the entry's are refused: kept as a name, they would show that person's address on the tablet.
- The check-in names the expected guest it came from, and the server removes that row in the transaction that stores the visit. An unused row is removed after its day's midnight at its site.
- Where the guest names at the tablet the person the entry holds, the same transaction keeps that person and who entered the guest beside the visit, in `visit_person`, for the message of the arrival. That row is no part of the record or of its chain, and is removed a day later.
- The person visited is told at once that a guest is scheduled, by each way that is on and reaches them, and the page's answer says who is told and how ("Who is told"). The entry keeps, for each way, that its message is owed until it left.
- A check-in that sends no answer to the US person question has the answer of the entry it names, read in the transaction that stores the visit. Where the entry holds none, or is gone, the check-in is refused and the tablet asks the guest. An answer the guest gave is the visit's, whatever the entry holds. An entry gives its answer only to the name it holds: a form whose name was typed over is asked the question.
- A check-in that names an entry and sends no email address has the entry's, read in the same transaction and given, as the answer is, only to the name the entry holds. An address the guest typed is the visit's. No kiosk route returns the entry's address: the form's field stays empty on the tablet.

## The record

The record is an append-only event log. Nothing is updated in place. `migrations/` is the schema; these are its tables:

| Table | Holds |
| --- | --- |
| `event` | The log: sequence, visit, type, site, kiosk, server UTC time, NDA version, detail digest, replaced head, `prev_hash`, `row_hash` |
| `visitor_detail` | The personal data of one visit, with its salt |
| `nda_version` | Every NDA text ever published, with its SHA-256 |
| `kiosk` | Enrolled tablets: site, label, token hash, the public key of the tablet's browser, when enrolled and revoked |
| `user`, `user_identity`, `user_site` | Everyone who may sign in, each directory's own name for a person, and the sites of a Host |
| `site_person` | The people of each site as the last read of its groups found them: name, address, user principal name, object ID in Entra ID. `directory_person`, in which an earlier version kept the names alone, is read and written no longer |
| `expected_guest` | Guests entered ahead of their visit, each with the person visited and whether that person is still owed word of it, by email and in Teams |
| `visit_person` | The person a Host picked for a guest who checked in, and who entered the guest, for a day |
| `admin_session` | Signed-in staff, by the hash of the session id |
| `site` | The sites: code, name, time zone, the front desk's address |
| `setting` | What an Administrator set, a line each, and what the service keeps for itself while people are told: how far each way came in telling of arrivals, the alerts last told, and whom Teams refused within the week |

Event types: `check_in`, `check_out`, `check_out_undone`, `staff_check_out`, `auto_close`, `purge`, `restore`, `reset`, `publish`.

There is no `visit` table. A visit is its events, and its state is read from the latest of those that say where a visit stands, which is every type before `purge` in that list: it is open when that event is `check_in` or `check_out_undone`. A unique index on the visit id of `check_in` events is what makes check-in idempotent.

Integrity rules (**must**):

- `row_hash` is SHA-256 over `prev_hash` plus the canonical serialization of the row.
- The detail digest is SHA-256 over the canonical `visitor_detail` row, so the chain commits to what the guest entered and agreed to. The row carries a salt of 16 random bytes, made at check-in and removed with the row, so that after a purge the digest left in the chain cannot confirm a guess at who visited.
- Publishing an NDA text stores the `nda_version` row and appends a `publish` event in one transaction. The event carries the SHA-256 of the text, so the chain commits to every text a guest agreed to. No text is copied into the chain or into a visit's rows: a check-in names its version by id. A record with no `publish` event gets one for each of its versions at the next start.
- Triggers reject `UPDATE` and `DELETE` on `event` and `nda_version`, and `UPDATE` on `visitor_detail`. A detail row is written once and deleted once.
- The retention purge deletes the `visitor_detail` row and appends a `purge` event in one transaction, then empties the write-ahead log into the database file. The chain stays whole and shows that a record existed and was purged, and with `secure_delete` no byte of either file holds the row.
- Timestamps are server-side UTC, displayed in the site's time zone. Client clocks are never trusted.
- **Verify** checks every link of the chain, the digest of every detail row that still exists, that every visit without a detail row has a `purge` event, and the text of every NDA version against its `publish` event. A visit is held to its first `check_in` event and a version to its first `publish` event: a second one is a problem Verify names. It runs at startup and when an Administrator asks. A failure raises `chain_broken` and never stops the service: the lobby keeps working and new events keep appending.

What the chain proves: a change to any row is detected unless every later hash is recomputed as well, and someone who can write the database file can do that. So the head of the chain (the last sequence number and its `row_hash`) is recorded where the service cannot rewrite it afterwards: the scheduler logs it once a day, the Verify page shows it, and every printed visit record carries its own row hashes. Verify takes a recorded head as an optional input and says whether the chain contains it. Once logs are forwarded to the SIEM, the anchor is outside the container with no further work.

**Canonical serialization.** Hashes are computed over one exact byte format, so any future implementation can verify old records: the ASCII prefix `v1`, then each field in the column order documented in `internal/visit`, each as its UTF-8 byte length in decimal, a colon, and the bytes. Integers are decimal text, times RFC 3339 UTC to the second, booleans `0` or `1`, raw bytes lowercase hex, and a null has length `-1` and no bytes. Golden test vectors for the format are committed and never change.

**The visit record.** The staff view renders a print-styled page per visit: the exact NDA text of its version, the visitor's details, the acceptance statement, time, site, kiosk, and the record's hashes. Printing it to PDF from the browser is the file copy. There is no PDF library.

## Interface specification

The routes, settings and limits are the contract. Changing one takes an entry in `docs/DECISIONS.md`.

### Routes

What a tablet and anyone on the network can ask:

| Method and path | Caller | Purpose |
| --- | --- | --- |
| `GET /` | Kiosk | The kiosk page, the attention page, or the page that enrolls a device |
| `POST /enroll` | Kiosk | Exchange a one-time code for the kiosk cookie, and hand over the public key of the browser |
| `POST /enroll/key` | Kiosk | Exchange a signature of that key for a new kiosk cookie |
| `PUT /api/visits/{id}` | Kiosk | Check in |
| `GET /api/visits/open` | Kiosk | Today's open visits of this site: id, first name, last initial, check-in time |
| `POST /api/visits/{id}/checkout`, `.../checkout/undo` | Kiosk | Check out, and undo it |
| `GET /api/expected`, `GET /api/expected/{id}` | Kiosk | Today's expected guests of this site: id, first name, last initial. One of them: name, company, host, purpose, and whether its host answered the US person question |
| `GET /static/{version}/{file}` | Any | Embedded assets, cached as immutable |
| `GET /look/{look}/{file}` | Any | A stylesheet with the theme's rules in front of it, cached as immutable under the name of the look |
| `GET /media/{file}` | Any | An uploaded logo or background under the name of its content, cached as immutable |
| `GET /healthz` | Any | Status, build version, NDA id, alerts |
| `/admin/login`, `/admin/login/oidc`, `/admin/callback`, `/admin/logout` | Any | Sign-in with a name and a password or through Entra ID, and sign-out |

The staff routes are one table, `routes` in `internal/admin`, where each names the role it needs. Staff is a Host or an Administrator, and a Host is answered only for the sites assigned to them: a visit or an expected guest of another site is not found. Admin is an Administrator alone. A test walks the table against a second one that says what each role must get, and fails for a route nobody decided about. The pages:

| Page | Role | What it does |
| --- | --- | --- |
| Dashboard | Staff | Today at the user's sites in three numbers, and one list of the day as it stands: every guest on site and every guest still expected today. A list of fewer than twelve lines is filled with guests expected on the days ahead, four at most, and then with the latest visits that ended. For an Administrator the setup checklist, until every step is done or it is dismissed |
| Account | Staff | One's own local password, and the second factor of an account that signs in with a password |
| Visits | Staff | Search, the visit record, the close of an open visit, and the CSV export of a date range |
| Expected | Staff | Expected guests: list, enter, remove |
| Agreements | Admin | View and publish the NDA text; the heading over it on the tablet |
| Kiosks | Admin | Enroll and revoke tablets |
| Visit Log Integrity | Admin | The chain's head, and Verify. Integrity in the navigation |
| Backups | Admin | Schedule and destination, Back up now, Download, Restore, Reset |
| Users | Admin | A table of every account that fits a window of 1,366 pixels without scrolling sideways. Under each name are the names the account signs in with, which tell two people of one name apart, its sources, its email address and its last sign-in. A search box filters the table by name, username or email address. A local account's role and a Host's sites are saved as soon as they change. Reset clears the second factor, and Disable and Enable take one click. Edit opens a panel beside the row with a local account's email address and a new password. The page also creates a local account, and has Sync directories while a directory is a source. An Administrator's own row is a row like any other |
| Authentication | Admin | Entra ID and Active Directory, each with its two groups and the group each site's tablet suggests from; Sync directories while a directory is a source |
| Microsoft 365 | Admin | The one registration with Microsoft 365: the cloud, the tenant and the application; the certificate, made here, handed out for upload, and renewed; each permission the installation uses beside what the registration was granted, with what uses it, what it gives access to and its status; Test connection; the Teams app, to download. Beside the registration's form, the steps that set it up in the Microsoft Entra admin center, and with the Teams app those of the Teams admin center: each a line, in the admin center's own navigation and labels, with a link to the admin center of the cloud that is selected |
| Notifications | Admin | How a message leaves: not at all, through Microsoft 365 as one mailbox, or through an SMTP server; the address messages are from; the alerts address; a test message to an address typed, with what came of it. Whether people are told in Teams, for how many people Teams refused a notification within the week, and a test notification to one's own Teams |
| Auditing | Admin | Where the log is forwarded to: nowhere, or a syslog collector over TLS, over TCP or as UDP datagrams, with the collector's name, its port and the authority of its certificate; whether the collector takes the log, since when it does not and why, how many lines wait and how many were not forwarded. And the list in SharePoint every visit is written to: on or off, the site's address and the list's name, the columns the list has to have as a tree under the list's name (a column a line: its internal name, its type and what it holds), whether SharePoint takes the visits, since when it does not and why, and a check of the list |
| Sites | Admin | Add a site, name it, set its time zone and its front desk's address, remove one that no tablet is registered at. The form that adds a site changes none: a code that a site has is refused |
| Settings | Admin | The organization's name, the public address, the retention period |
| Appearance | Admin | The mode, a ready-made or custom theme, the welcome message, the background, the logos, each saved by itself |
| Web Server | Admin | TLS versions, key exchange groups, cipher suites, HTTP/3, compression, the names it answers |
| TLS Certificate | Admin | The active certificate; import of another as PEM, DER or PKCS #12; a self-signed one; a private key and CSR generated here |
| Updates | Admin | The running release, the last run and its output as it is written, a link to the release's changelog on GitHub, the schedule, Update now, Check for updates |
| Database | Admin | The file's facts and tuning, upkeep by hand (check, checkpoint, optimize, compact), a restart of the service |

### Configuration

An Administrator sets these on the staff pages. Each is stored in the database, so a backup holds it and a restore brings it back. A reset keeps all of it.

| Setting | Page | Meaning |
| --- | --- | --- |
| Sites | Sites | Each site's code, which the record names and which never changes; its name; its time zone, which decides when its day begins and ends. The first site's clock is the one the backup schedule runs on. A site goes only when no tablet is registered at it; its visits stay. |
| Organization | Settings | The name on the tablet's Welcome and on the staff pages. |
| Public address | Settings | The HTTPS origin staff and tablets use. Sign in with Microsoft is offered only once it is set. |
| Retention period | Settings | Days a visitor's details are kept. It has no default: while it is not set nothing is purged, and every Administrator's page says so. |
| Look | Appearance | The mode and the theme. |
| Welcome message | Appearance | The line under the logo on Welcome. Unset, there is none. |
| Agreement heading | Agreements | What stands over the NDA text on the Agreement screen. Unset, it is Our confidentiality agreement. It is no part of a version. |
| Background | Appearance | None, a solid color, or the uploaded picture or video. An upload chooses itself. |

Five more are an Administrator's and are not in the database, because they are about this container and not about the record, so a restore leaves them as they are:

| Setting | Page | Meaning |
| --- | --- | --- |
| Web server | Web Server | Every value is one of a fixed list that the page shows whole. The defaults: TLS 1.3 alone; X25519 with ML-KEM-768, X25519, P-256 and P-384; HTTP/3 off; Zstandard and gzip; every name answered. |
| Certificate | TLS Certificate | The certificate the web server serves, with its private key and certificate chain. |
| Update schedule | Updates | Whether the update run starts by itself, on which days, after which hour, and with how long a random delay at most: none, 15 or 30 minutes, 1 or 2 hours. The default is every day after 02:00, with up to 30 minutes. |
| Database tuning | Database | A file beside the database, read when it is opened. |
| Logo and background | Appearance | Files in `media/` of the data directory. A backup does not hold them. |

The first three are asked of root's own run through `system/` of the data directory, and hold within seconds, or once an update run that is under way has ended, or are refused with the reason ("Host and process"). The backup settings, the sign-in sources, the registration with Microsoft 365 and the email settings and the auditing settings are files of their own in the data directory, because they hold secrets or name what this container reaches on its network.

What stays root's to write: the web server's configuration, the certificate and its key, the update run's schedule, and the repository the kiosk follows, with a deploy key where that repository is private. For the first three a page asks and root's run decides. The repository and its key no page touches.

Provisioning may be given `/etc/visitor/visitor.env`, for an installation that is to be set up before anyone signs in:

- The file is one `KEY=value` a line, taken as it stands and never run as shell.
- At a start, each of `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS` is taken for whatever nobody has set yet, and never again once it was set, also when an Administrator emptied it since. A value it cannot take is logged and stops nothing.
- The first site's time zone there becomes the container's clock, and where no certificate is brought the address's host name goes into the one the container makes.

Paths are not settings: the socket is `/run/visitor/visitor.sock` and the data directory is `/var/lib/visitor/`.

### Limits

| Input | Limit |
| --- | --- |
| Request body | 64 KB |
| Sites | 50; a code of 2 to 8 capital letters or digits; a name of 60 characters |
| Organization's name | 60 characters |
| Welcome message | 200 characters |
| Agreement heading | 80 characters |
| Retention period | 1 to 36,500 days |
| Restore upload | 64 MB, on that one route, which also sets its own read deadline |
| Certificate upload | 1 MB, on that one route; 8 files of 256 KB each; 32 certificates |
| Logo | 1 MB; a PNG, an SVG or a GIF |
| Background | A PNG or JPEG of 8 MB; a GIF, MP4 or WebM of 64 MB, on its route, which also sets its own read deadline; a picture of 8,192 pixels a side |
| Names the web server answers | 16, each a host name or an IPv4 address |
| Visit id | A well-formed version 4 UUID |
| Name, company, host | 1 to 100 characters (company may be empty) |
| Email | Up to 254 characters, optional, syntax checked |
| Purpose | 1 to 200 characters |
| Check-ins | 10 per minute per kiosk |
| Enrollment attempts | 5 per 10 minutes per source address, which is the address Caddy reports |
| One-time enrollment code | 8 characters from `crypto/rand.Text`'s alphabet (40 bits), single use, valid 10 minutes |
| A challenge for a tablet's key | Valid 1 minute, and until the service starts again |
| A local account's password | 12 to 128 characters, any characters, no rule about their kind |
| Sign-in attempts | In 10 minutes, 5 per name and 20 per source address. A person of Active Directory has 5, by whichever of their two names. The Account page allows 5 checks of the current password or of a verification code per account in 10 minutes |
| A second factor's code | 6 digits, 30 seconds, one step early or late accepted, each code once |
| A kiosk's label | 1 to 50 characters |
| Visits | 500 lines on the page; the export has no limit |
| Dashboard | 50 lines of a kind, the rest counted |
| Names a tablet suggests | 1,000 per site. A group of either directory with more people is not read, nor are a site's two groups with more together, and `directory_failed` says so |
| Expected guests | The visit's own limits for name, company, email, the name of the person visited and purpose; a day from today to 90 days ahead; the US person question answered Yes or No, or left to the guest |
| Telling | Within an hour of what a message tells, or not at all; the person picked for a guest is kept beside the visit for 24 hours; a person Teams refused is counted for a week, and 200 of them at most |
| Forwarding the log | 1,000 lines wait for a collector that is away; the collector is asked again at most 30 seconds apart; a connection it ends within five seconds of taking it is a failed try; `syslog_failed` after five minutes; three seconds for what waits at the stop; a datagram of at most 8,192 bytes |
| The visitor log | Within a minute of what happened to a visit; 200 visits a minute at most, the rest at the next; a site's address of 400 characters and a list's name of 255 |
| A message | The HTML under 80 KB; a logo inside it of 200 KB at most, a PNG or a GIF; 30 seconds to leave by SMTP; through Microsoft 365, the 15 seconds of each call |

## Security requirements

The kiosk is an untrusted device in a public lobby. It can add records and close today's visits, and nothing else. Every requirement below is a **must**.

### Network

- The container accepts inbound TCP 443 and TCP 80 only, with UDP 443 where an Administrator turned HTTP/3 on, and nothing else in it listens. It runs no SSH server: an operator enters it from the Proxmox host. If one is ever added, it is reachable from the Management VLAN only.
- The tablet network may reach the container on TCP 443 and whatever the MDM and OS update services need, and nothing else internal.
- Container egress is limited to: the package repositories; GitHub, over HTTPS for a read-only fetch, or over SSH where the installation follows a private copy with a deploy key; the sign-in and Microsoft Graph addresses of the registration's cloud once the registration with Microsoft 365 is set up; the domain controllers once Active Directory is one, on TCP 636, or 389 where plain LDAP was chosen; the SMTP server once email leaves through one, one host on the port entered; and the backup destination once one is set, one host on TCP 22 or 445.

### Kiosk trust

- A tablet is enrolled by an Administrator generating a one-time code, entered once on the device, and can be revoked at once.
- Enrollment sets a random 260-bit token in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`: a Strict cookie stays behind when the page is reached from a link, another app or a redirect, and the tablet then looks like one that was never enrolled. The server stores only its hash. Chrome keeps no cookie longer than 400 days, so every `GET /` from an enrolled kiosk sets the cookie again.
- **A tablet's browser holds its enrollment twice: the cookie and a key.** A browser can lose a cookie alone: its clock jumps past the cookie's end, its cookie file is damaged, something clears cookies and nothing else. The key is an Ed25519 pair that the page of a device that is not enrolled makes with the Web Crypto API and keeps in IndexedDB. Its private half cannot be exported, so no script can read it out, the page's own included. Its public half goes to the server with the enrollment code and stays on the kiosk's row.
- **A signature gets the cookie back.** The page of a device that is not enrolled comes with a challenge: a moment one minute ahead, and a mark of it that only the running service can make. A browser that holds a key signs the challenge and sends key, signature and challenge to `POST /enroll/key`. For a key that is an enrolled kiosk's the answer is a new token in the cookie, which ends the token the kiosk had, and the kiosk page comes up; the log line names the kiosk. A key that is no kiosk's makes way for a new one in the browser. Any other failure is tried again each minute, unless a code is being typed. So a tablet asks for a code again only when its browser lost cookie and key at once, which clearing the browser's data for the site does, or when it was revoked.
- **Revoking a kiosk ends its key with its token,** and a reset ends every key. A restore keeps the keys of the tablets it keeps. Clearing a tablet's cookies does not end its access: Revoke does.
- Kiosk routes are write-only apart from three things a lobby needs: the check-out list, today's expected guests, and the suggested names. No kiosk route returns a closed visit, a visit of another day or site, or any field of a visit beyond the check-out list's four. Of an expected guest it returns the four fields that guest's host typed and whether the host answered the US person question, never the answer, and of staff a display name.

### Staff access

- **Two roles.** An Administrator reaches everything, at every site. A Host reaches the visits, the export and the expected guests of the sites assigned to them, can close an open visit there, and reaches nothing else. Every route names the role it needs.
- **Three sources.** Entra ID, Active Directory, and local accounts. An Administrator turns the first two on and off on one page. Local accounts are always there, so a wrong setting never locks everyone out.
- **The role comes from the source, at every sign-in.** For Entra ID and for Active Directory it is membership of one of two groups, nested membership included. For a local account an Administrator sets it. Someone who holds both is an Administrator, and someone who holds neither is refused.
- **A person is one account, whichever source they sign in through.** Each directory has a lasting name of its own for a person: the entry's `objectGUID` in Active Directory, the account's object ID in Entra ID. An account keeps one of each, and a sign-in or a read finds the account by it. A name the record does not know yet is the account's of whoever has the same account in Active Directory, told by its security identifier, which a directory keeps as `objectSid` and Entra ID repeats in the token's `onprem_sid` claim for an account it was synchronized from. Failing that it is the account's of the one person with the same user principal name. Otherwise it is a new account. Two accounts that a sign-in or a read shows to be one person are joined: the one that has signed in stays, with the sites of both and the second factor it has or the other had, an account that was disabled under either name stays disabled, and the other's sessions end. Nothing ties two accounts by a mail address or a display name, two names of one directory are two people, two security identifiers that differ are two people whatever else agrees, and a local account is never anybody else's.
- **A Host's sites are assigned in the app,** by an Administrator, person by person. A Host with no site sees no visits. A person can be assigned as soon as the app knows of them: a local account when it is made, a member of either Active Directory group after the day's read, anyone else after their first sign-in.
- **The Staff Sign-in page** takes a name, a password and the second factor's code, and shows Sign in with Microsoft when Entra ID is on. A name is looked for among the local accounts first and in Active Directory after, so a directory outage never shadows a local account and the directory is never sent a local account's password.

Entra ID:

- It is reached through the installation's one registration with Microsoft 365, and is off while that is not set up, whatever the Authentication page holds.
- OIDC authorization code flow with PKCE against the registration's tenant, validating state, issuer, audience, nonce and signature. The code is redeemed with the registration's certificate. The sign-in asks for `openid profile`: who the person is, and nothing of their data.
- A person is known by the account's object ID, the token's `oid` claim, which is the same in every token and in every list of a group. A token without one is refused.
- The two groups are named by their object IDs. Once the token is checked, one call to Microsoft Graph asks which of the two hold the person, through however many groups inside them. Multi-factor is enforced by Conditional Access, not by the app.
- The read that lists the people of Active Directory lists Entra ID's as well: the members of the two groups and of each site's suggestion group, nested groups included, by display name, with each person's user principal name and address, a page of 999 at a time. Whether an account is disabled is not read: a disabled account cannot sign in at Microsoft, and it leaves the lists when it leaves its group.
- An account that an earlier version knew by the token's subject is found by it at that person's next sign-in, whose token carries both names, and is kept under the object ID from then on.
- A person's name is the token's `name` claim, and their sign-in name only where a token carries none: a Host's name is what a tablet suggests to a guest, and an address is not for a lobby.
- A person's user principal name is the token's `upn` claim where the registration adds one, and its `preferred_username` otherwise. `onprem_sid` is an optional claim: a registration that adds it to its ID tokens ties a person to their account of Active Directory exactly, also where the two directories name them differently.

Active Directory:

- LDAPS on TCP 636 is the default: TLS 1.2 or newer, the server's certificate checked against the authority certificate an Administrator pasted, and no way to turn that check off. There is no StartTLS.
- The directory may have a secondary server beside the first, under the same port, connection and authority. A sign-in and a read are answered by whichever answers, and the one that answered last is asked first. A read asks each by itself as well: a server that does not answer while the other does is said on the page that asked, and raises `directory_failed` until a read finds both.
- An Administrator may choose plain LDAP on TCP 389 for a directory that offers nothing else. Names and passwords then cross the network unencrypted, and the page says so for as long as the choice stands.
- People are looked for under one search base and nowhere else, at a sign-in and at a read, wherever the groups themselves lie: a base that is one organizational unit leaves out the accounts of the unit beside it.
- The app binds as an account that can only read, finds exactly one enabled user whose `sAMAccountName` or `userPrincipalName` is the name typed, escaped for the filter, and then binds as that user with the password typed. An empty password is refused before any bind, since a directory takes one as an anonymous bind and answers success.
- The two groups are named by their distinguished names, and membership is asked with the rule that follows nested groups (**verify**: `1.2.840.113556.1.4.1941` against Active Directory itself; the lab's stand-in follows the rule by its own code).
- Once a day, whenever the page is saved, and when an Administrator presses Sync directories on the Users or the Authentication page, the same account reads the enabled members of the two groups and of each site's suggestion group, nested groups included, by `displayName`, with each person's `userPrincipalName`, `mail` and `objectSid`, which a sign-in reads as well. The people of the two groups are on the Users page from then on, each with the role their group gives and, under the name, the `sAMAccountName` they sign in with, and the page's answer to a save counts them by role. Who has signed in keeps their role until their next sign-in, and who never did and is listed no longer is forgotten. A read that fails keeps the lists as they were and raises `directory_failed`, whose banner names the directory. One directory that fails stops the read of the other no more than it stops a sign-in: a site keeps the people it has while either of its groups was not read, and has the people of both when both were. Someone both directories name, by the same user principal name, is one of the site's people, with what each said of them. A site without a group, and every site while both directories are off, has its Hosts alone.

**A person's address.** The address of a person of a directory is the directory's: a read brings it, a sign-in or a read that says none leaves the one there is, and no page changes it. The address of a local account is what an Administrator enters on the Users page. An address is on the staff pages alone: a tablet is given the names of a site's people and nothing else of them.
- Every call to the directory has a five second timeout.

Local accounts:

- A password is stored as its PBKDF2-HMAC-SHA256 hash, 600,000 rounds, with a salt of 16 random bytes, from `crypto/pbkdf2`. A wrong name costs the same work as a wrong password and gets the same answer. With Active Directory on, a name that is no local account is asked of the directory after that work, so such a sign-in takes longer than a local one.
- **The first account.** A database with no user gets one at startup: the local Administrator `admin` with the password `password`. Its first sign-in leads to one page and nowhere else until it has set a password of its own. While an Administrator's account has a password it was given and did not choose, `/healthz` carries `default_password` and every Administrator's page says so.
- The last enabled local Administrator cannot be disabled, demoted or removed.
- **The way back in.** An operator who is root in the container makes the empty file `/var/lib/visitor/reset-admin` and restarts the service. Startup puts `admin` back as a first account, enabled, with the default password and no second factor, removes the file, and says so in the log.

The second factor:

- A time-based one-time code (RFC 6238, SHA-1, six digits, thirty seconds), built from the standard library. A code is accepted once.
- It is offered on the account page to every session that signed in with a password, checked here or in Active Directory. Nobody is made to take it, unless an Administrator turns on the switch that requires it: such a session of an account without one is then held to its account page until it has one. Entra ID's second factor is Entra ID's: a person of both directories who signed in through Microsoft typed no password here, and is offered and owed none in that session.
- Enrollment shows the key as a QR code and as text, and the factor is on once a code of that key was entered together with the account's password: a local account's own, and for an account of Active Directory the name and the password it signs in with. Turning it off takes a code. An Administrator can clear any account's, their own included, for a phone that is lost.

Sessions and the log:

- Sessions are server-side, expire after 30 minutes idle and 8 hours absolute, and ride in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`: a Strict cookie would not survive the redirect back from Microsoft's sign-in.
- A request that a page's script makes by itself, to renew what the page shows, is answered and is no use of the session, so a page left open signs out after 30 minutes like any idle one. The browser says which request is which in `Sec-Fetch-Dest`, a header no script can set.
- A session names a user and the source it was signed in through, and every request reads that user's role, sites and disabled flag anew, so what an Administrator changes applies to the next request. What the source changes applies at the next sign-in, eight hours later at most.
- Every staff action, and every sign-in, refused ones included, is logged with the user's identity. A refused sign-in that was for an account names the account; what was typed for a name no account has is not written down.
- A download, the export or a snapshot, starts from the staff pages: a request the browser marks as cross-site (`Sec-Fetch-Site`) is refused with 403. A name that a sign-in source gives a person is held to the rule of a typed line and to a name's length before it is stored or suggested.
- The sources' settings are files in `auth/` of the data directory, owned by the service user, mode 0600. No snapshot carries them, and a restore or a reset leaves them as they are. The directory account's password is written once and never shown again.
- The users are in the database, so a snapshot carries their password hashes and second-factor keys to wherever it goes.

### Microsoft 365

- **One registration.** Everything this installation asks of Microsoft 365 goes through one single-tenant app registration in Entra ID, which an Administrator enters on one page: the cloud, the tenant's ID and the application's ID. No licensed user is needed. `docs/MICROSOFT365.md` has the steps in the tenant.
- **Three clouds.** Commercial and GCC tenants sign in at `login.microsoftonline.com` and have Microsoft Graph at `graph.microsoft.com`. GCC High has them at `login.microsoftonline.us` and `graph.microsoft.us`. Their Teams is at `teams.microsoft.com` and, for GCC High, at `gov.teams.microsoft.us`. Any other cloud is entered by its addresses, each an HTTPS address: where it signs in, where its Microsoft Graph is and, where people are to be told in Teams, where its Teams is.
- **No client secret (must).** The registration proves itself with a certificate. The service makes the key, RSA of 3,072 bits, and a self-signed certificate of two years, and hands out the certificate for upload to the registration. The key is a file in `m365/` of the data directory, owned by the service user, mode 0600, and never leaves it: no page, download, snapshot or log line holds it. Each proof is a token signed with it (PS256, the certificate named by its SHA-256 thumbprint), for the one token endpoint, good for five minutes and taken once.
- **Renewal without a gap.** The next certificate is made beside the one in use and waits. Whenever a token is asked for, it is tried first; it takes over at the first token Microsoft gives for it, and until then the one in use answers. An Administrator may discard it while it waits. `m365_certificate_expiring` is raised 30 days before the one in use ends.
- **The least privilege (must).** The sign-in asks for `openid profile` alone, and the registration needs only the application permissions of the features that are on. Entra ID needs `GroupMember.Read.All` and `User.ReadBasic.All`. The visitor log in SharePoint needs `Sites.Selected`, which by itself reaches no site, and a grant to write on the one site that has its list ("Auditing"). The page lists each with what it allows and how the registration stands with it: granted, missing, or not needed while its feature is off. A permission the registration holds that nothing here uses is listed as more than the installation uses, to be removed. What was granted is read from the token Microsoft gives, at a check and whenever a token is asked for, and takes no permission of its own. Email through Microsoft 365 takes no permission of Microsoft Graph at all ("Email"), and the Graph permission `Mail.Send`, which allows sending as every mailbox of the tenant, is named for what it is where the registration holds it, as are `TeamsActivity.Send` and the permissions that reach every SharePoint site of the tenant.
- **The Teams app.** A person is told in Teams by an app of the registration that is installed for them, and the page hands that app out, as a package to upload to the tenant's Teams. The package is the same whenever it is made for a registration:
  - A manifest that names the registration, in the app's own ID too, and asks for one right of whoever the app is installed for: `TeamsActivity.Send.User`, to put a notification into their activity feed.
  - The kinds of notification that are sent, each with the words Teams writes it in: a guest is scheduled, a guest has arrived, a test.
  - Two icons. No tab, no bot, no domain: the app has nothing to open and reads nothing.
  - Installing the app for a person is what gives the right. Entra ID grants nothing for it and no token names it, so the page's list of permissions does not show it. The Graph permission `TeamsActivity.Send`, which reaches everyone in the tenant, is named for what it is where the registration holds it.
- **A notification** goes to `POST /users/{person}/teamwork/sendActivityNotification` for a person named by their object ID or their user principal name: one of the declared kinds, the values of its words, a topic in words and a line of preview. A topic in words has to carry a link into Teams, which leads to the app in the cloud's own Teams. Teams refuses a notification for a person the app is not installed for (403) and for one it does not know (404).
- **Calls.** A call to Microsoft, those of a sign-in included, has a timeout of 15 seconds, follows no redirect, and reads an answer of 4 MiB at most. One client makes them all. The next page of a list is asked for only at the cloud's own Graph address. A token is kept in memory until five minutes before it ends, and forgotten when the registration changes or Microsoft refuses it.
- **A registration that is wrong stops nothing.** It is stored whatever Microsoft says of it, and the page says what Microsoft said. One that cannot be read at startup is no registration: Entra ID is off, and the local accounts and Active Directory sign in.
- No snapshot carries the registration or its key, and a restore or a reset leaves them as they are.

### Email

- **One message, two ways out.** A message is written once, as MIME, and leaves the way an Administrator chose on the Notifications page: not at all, through Microsoft 365, or through an SMTP server. Both ways are handed the same bytes. Every message is from one address, in the organization's name.
- **A letter and a layout.** Whoever has something to say hands over a letter: a subject, a preview line, a heading, paragraphs, particulars as label and value, and a note. One layout, `web/templates/mail.html` and its plain twin `mail.txt`, makes every letter a message, so no message looks unlike another.
- **The message.** A plain text part and an HTML part as alternatives, the plain one first, each in UTF-8 and quoted-printable, so every line is ASCII, at most 76 characters, and ends in CR LF. The headers are From, To, Subject, Date, Message-ID, MIME-Version, and the two of a machine's message, `Auto-Submitted: auto-generated` and `X-Auto-Response-Suppress: All`, so that nobody's absence answers a kiosk. A header is one line whatever a letter's words hold: what cannot be seen in them becomes a space, what is not ASCII is written as RFC 2047 has it, and a long header is folded.
- **Drawn by every reader (must).** The HTML is held, by a test over every letter, to what the mail reader that draws least still draws:
  - One column of at most 600 pixels, laid out with tables that say `role="presentation"`.
  - Every style on its own element. No stylesheet, script, web font, SVG, form, background picture or `data:` picture, and nothing fetched from anywhere.
  - Each ground color as a `bgcolor` attribute beside its style, and its own type on every cell and paragraph, from a stack of system fonts.
  - No pure white and no pure black, which a reader that turns colors around for the dark leaves readable.
  - A hidden preview line, a title, the language, and a size said for every picture.
  - For classic Outlook, which draws with Word's engine, a table of a fixed width around the layout and the scale of a pixel, in comments only it reads.
  - No link. A message says what happened and asks nobody to press anything.
- **The look is the organization's.** A message opens with a band in the accent of the light palette and stands under the organization's name. Where the logo of the light pages is a PNG or a GIF of at most 200 KB it rides inside the message, as a part beside the HTML that names it by its `cid:`, shown within 240 by 48 pixels with the name as its alternative text. Any other logo leaves the name in type. No picture is ever fetched from the kiosk, which a mail reader outside the network could not reach.
- **Through Microsoft 365.** The message goes to `POST /users/{mailbox}/sendMail` in Graph's MIME form, with the registration's token, to be sent as the mailbox the From address names: a shared mailbox, which needs no license. The right to send is Exchange Online's role `Application Mail.Send`, given to the registration for that one mailbox (`docs/MICROSOFT365.md`). No token names it, so the test message is what shows it.
- **Through an SMTP server.** One of three connections: STARTTLS, which is the default and on port 587; TLS from the first byte, on 465; or none, on 25, for a relay that offers nothing else, with the page's warning for as long as that stands.
  - TLS is 1.2 or later, and the server's certificate has to be for its name. Where an authority's certificate is pasted, it is the only one trusted; where none is, the system's are.
  - With STARTTLS, a server that does not offer it is sent nothing.
  - An account is optional, signs in with PLAIN, and is never used without encryption: the page refuses the two together.
  - A message has 30 seconds to leave.
- **What a failure is.** A send ends with the server's yes, with email being off, or with a failure that says which of two kinds it is. A refusal of one message, or of whom it is for, is that message's alone: the next is tried. Anything else is the way out failing, and no message leaves until something is put right: the server away, its certificate not accepted, the account or the sender refused, the mailbox not the registration's to send as, and a relay's answer that it does not relay for this installation (a 5.7 status).
- **The test message** is sent from the page to an address typed, the way that is stored, and the page says what came of it, with the SMTP server's own line where it gave one. Saving the page sends nothing.
- **Settings.** `mail/settings.json` and `mail/smtp-password` of the data directory, owned by the service user, mode 0600, written whole or not at all. The file holds whether people are told in Teams as well, so the page that sets both is saved whole. The password is written once and never shown again, and goes when the account is emptied. No snapshot carries them, and a restore or a reset leaves them as they are. Settings that are not whole at startup leave email off and stop nothing.
- **Never logged:** an address a message is for. A refusal of one message goes to the log as the server's number alone, since its words may name the address.

### Who is told

The service tells people of three things, by two ways: an email, and a notification in Teams. Each way is on or off by itself on the Notifications page, and a person is told by every way that is on and reaches them.

| Message | When | To | By |
| --- | --- | --- | --- |
| A guest is scheduled for you | A Host enters an expected guest | The person visited, where they are not the one who entered the guest | Email and Teams |
| Your guest has arrived | A check-in is committed | The person visited, or else the site's front desk | Email and Teams; the front desk by email alone |
| An alert was raised or cleared | The list of alerts is not the one last told | The alerts address of the Notifications page | Email alone |

- **The person visited is no role.** They sign in to nothing and have no account: they are one of a site's people, with the address and the names a directory's read brought. Administrator and Host stay the two roles.
- **The two ways.** Email is on while the Notifications page says how it leaves ("Email"). Teams is on while it is chosen there and the registration has its certificate and its cloud's Teams address ("Microsoft 365"). Email reaches a person who has an address. Teams reaches a person a directory named by their object ID in Entra ID or by a user principal name, and for whom the Teams app is installed.
- **Whom an arrival is told to,** by each way for itself, the first of these that holds:
  1. The person a Host picked for the entry, where the guest names that person at the tablet and the way reaches them.
  2. The one of the site's people who has exactly the name the guest gave, where that is one person and the way reaches them.
  3. By email, the site's front desk, an address of the Sites page, in a message that says whom the guest asked for.
  4. Nobody.
- **What a message says.** The guest's name and company, the site, the day or the time by the site's clock, and who registered the guest. Never the guest's address, the answer to the US person question or the purpose of the visit. A notification in Teams says it in two lines under the site's name: the guest and the day, or that the guest has arrived, and a line of preview with the rest. A message of the alerts says what was raised, what was cleared and what still stands, each in the words of its banner.
- **The record is the queue (must).** Nothing is queued anywhere. Each way reads the check-ins from the record in its order, from a place of its own that the service keeps among the settings; an expected guest's entry says by itself, for each way, whether its message is owed; the alerts are compared with the list last told. A check-in, a saved entry and a save of the Notifications page wake the delivery, which no request waits for, and the scheduler tries again each minute. One delivery runs at a time, and in it the two ways run side by side: neither waits for the other.
- **Within the hour or not at all.** A message leaves within an hour of what it tells. An arrival or an entry that waited longer is passed over.
- **A way that fails holds its own line.** A refusal of one message is that message's, and the next is tried. While a way itself fails, nothing behind the message leaves by it, its alert stands (`mail_failed`, `teams_failed`), and each minute tries again. The first message that leaves by it clears the alert. The other way goes on meanwhile.
- **A person Teams refuses.** Teams refuses a notification for a person the app is not installed for, and for one it does not know. That is the person's own: it raises no alert and holds nothing up, and the email reaches them where email is on. The service keeps who was refused and when, for a week and for 200 people at most, and the Notifications page says for how many people that is. A notification that reaches a person takes them off that list. Of such a refusal the log gets Microsoft's status and code and never its words.
- **While a way is off nothing is owed by it, then or later.** The service keeps nothing for it, and an entry made meanwhile counts as told that way. Turned on, it starts at the end of the record, and email with the alerts as they stand. A restore and a reset start both the same way: what they brought is told to nobody.
- **The alerts.** While email is on, their list is compared after the scheduler's other jobs of the minute, and a change is one message. The first look, and every look while there is no alerts address, keeps the list and tells nobody. `mail_failed` is never mailed, and nothing is while it stands: it says that no mail leaves. `teams_failed` is mailed as any other is.
- **The test notification** goes to the Teams of the Administrator who asks for it: to their object ID in Entra ID, or else to a name they sign in with that is a user principal name. A local account has neither and is told so. The answer says what Teams made of it, which is the trial of the app: uploaded, installed for this person, and let through.
- **The log** names each message that left, was refused or could not be sent by its kind, its way, its visit or entry and its site. It never names whom a message was for.

### Auditing

What happened here is kept in two places this installation cannot rewrite afterwards, each set on the Auditing page: the service's log at a syslog collector, and the visits in a list in SharePoint.

The service's log is this installation's account of itself: every request of the staff with who made it, every sign-in and every one that was refused, what the scheduler did, and once a day the head of the record. It never holds a visitor's name.

- **Every line is forwarded (must),** as it is written to the file and with the same text. Nothing chooses among the lines, and no line is written for the collector alone.
- **The form.** A line is a message of RFC 5424: the facility local0, the severity of the line's level (an error 3, a warning 4, a debug line 7, anything else 6), the time the line was written, the host of the installation's public address, the application's name in lower case, the process ID, no message ID, no structured data, and then the line of the log itself, which is JSON.
- **Three ways.** Over TLS (RFC 5425, port 6514): the collector's certificate has to be good for the name entered, by the authority that was pasted and no other, or else by one the system trusts, and TLS 1.2 is the least. Over TCP or as UDP datagrams (port 514), for a collector that offers nothing else: the page says, for as long as that stands, that every line crosses the network in the clear. Over a connection a message has its length in octets ahead of it. A datagram is the message alone, cut at 8,192 bytes.
- **It never slows a request (must).** Writing a line puts it in a queue and returns. One sender empties the queue in order. While the collector is away the last 1,000 lines wait: a line more drops the oldest, which is counted. The collector is asked again after a second and then at most 30 seconds apart, and once it is back it is told first how many lines it did not get. A connection that the collector ends within five seconds of taking it is a failed try like any other: a collector that takes every connection and ends it is away, and is asked no more often than one that takes none. A line leaves the queue when it was written to the connection, so a line may arrive twice, and none that waited is dropped without a count. Syslog acknowledges nothing: a line written into a connection in the moment the collector ends it can be lost without one.
- **The file stays the whole log.** Forwarding takes nothing from it, and what the collector missed is in it.
- **`syslog_failed`** is raised once the collector has taken no line for five minutes, and cleared when it takes one. The log says each once. The page says since when no line was taken and why, how many lines wait, and how many were not forwarded since the service started.
- **A start and a stop.** The lines of a start wait until the settings are read, so the first line a collector gets of a run is the run's first. At the stop, what still waits has three seconds to leave.
The visitor log is the visits as an assessment asks for them, kept by the tenant's own rules and read by whoever the tenant lets into the list:

- **Every visit has an item (must)** from the moment the visitor log is turned on: made within a minute of the check-in, with the columns of the export. The item's title is the visit's ID, and its other columns are the site, when the guest checked in, the guest's name, company and email address, the person visited, the purpose, the answer to the US person question, the agreement's version, the state, when the visit ended, the tablet, and whether the details were purged here. A column of one line takes 255 UTF-16 units, so a purpose that is longer, which only one written beyond the basic plane can be, is cut for the list.
- **The item follows the visit.** A check-out, a check-out undone, a close by staff and the close at midnight change its state and when it ended, within a minute.
- **SharePoint keeps (must).** The service removes no item and empties none. When a visit's details are purged here, its item is marked as purged and keeps its text: how long the list keeps a guest is the tenant's to decide, with its own retention.
- **The record is the queue.** The list follows the record's changes of visits from its own place, kept as `audit_sharepoint` among the settings. A visit is written as it stands at that moment: its item is looked for by the visit's ID and then made or changed, so writing a visit twice changes nothing. A run brings over 200 visits at most and leaves the rest to the next minute.
- **Nothing from before.** Turned on, the list starts at that moment, and while it is off nothing is owed, then or later. A visit that began before and ends after gets its item when it ends, while its details are still here. A restore and a reset start the list at the end of what they brought.
- **A visit SharePoint does not take holds the line,** and every visit behind it, in the record's order: it is tried again each minute. `sharepoint_failed` stands until SharePoint takes it. The log says once that the list fails and once that it works again, with the visit's ID and its site and never a name, and of a refusal Microsoft's status and its word for it, not what it wrote beside them.
- **The list is the tenant's to make.** The registration may write to the one site and makes nothing there: `docs/MICROSOFT365.md` has the lines that make the list with its columns and give the grant. A save that turns the visitor log on, or names another list, finds the list first, by the site's address as a browser shows it and the list's name: a list that is not there, a site the registration has no grant on, and a list that lacks a column, each named, store nothing. The page asks for the list once more on request, and finds it again where it was made anew under its name.

- **Settings.** `audit/settings.json` of the data directory holds both, owned by the service user, mode 0600, written whole or not at all. No snapshot carries it, and a restore or a reset leaves it as it is. Settings that are not whole at startup forward nothing, write nothing and stop nothing.

### Web hardening

- Headers: `Strict-Transport-Security`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a `Permissions-Policy` that denies camera, microphone and geolocation.
- An uploaded file is kept as what its content is, never as what its name or the browser said: a logo is a PNG or a GIF whose header reads, or an SVG that is well-formed and declares no entities; a background is a PNG, a JPEG, a GIF, an MP4 or a WebM.
- A page shows a logo only as an image, where nothing in an SVG runs, and the file's own route answers with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`, so that an SVG opened by itself is as inert.
- Cross-site request protection on every state-changing route uses `http.CrossOriginProtection`, with no bypass patterns.
- All input is validated server-side for type, length and character set. All output goes through `html/template` contextual escaping. All SQL is parameterized.
- In the CSV export, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so nothing typed in the lobby runs as a formula on a staff computer.

### Host and process

- The container is unprivileged, with nesting off and no bind mounts from the host.
- The service user owns only `/var/lib/visitor/`. The binary and config are root-owned and not writable by the service.
- **The service asks.** The service changes nothing about the container. What an Administrator sets about the web server, its certificate and the update schedule, the service writes into `system/` in its data directory, as choices out of fixed lists and, for a certificate, one file that holds it with its chain and its key. The request names its form once that is newer than the first. A release that finds a form newer than its own, which is an installation set back to an older release, reads nothing of it: the pages change nothing in it, root's run changes nothing and starts no update run, and both say why.
- **Root decides.** Root's own run is `visitor system`, started each minute from root's crontab, the only code of the binary that runs as root. What cron starts hands the minute to a process of its own, `visitor system watch`, and returns. That process runs once, and again the moment the request or an offered certificate changes, so what a page asks for is under way within seconds. One such run watches at a time. What it cannot do is in its answer, which the page shows: a request it refuses, and an update run that could not be started.
  - It reads `system/` through `os.Root` of the data directory, takes the request only if every field is known and every choice is one of the lists, and parses and checks a certificate and its key itself.
  - The web server's configuration is text that run makes from the checked values. Nothing an Administrator typed reaches it but a host name whose characters were checked.
  - Before the change counts, Caddy validates it as Caddy's own user, is started again, and answers the service's health through it. Otherwise the files are put back.
  - No request can be written that turns TLS below 1.2 on, removes forward secrecy, or turns Caddy's admin endpoint on. With that endpoint off, nothing on the container reconfigures Caddy but this run.
- Caddy holds a request for up to 15 seconds while the service's socket is away, so a restart of the service is a pause for a tablet or a staff page and not an error.
- File access from the service goes through `os.Root` scoped to the data directory. The two things that cannot are named by paths the service builds itself: SQLite opens its files by path, and `scp` and `smbclient` are given the paths of the key, the host key and the credentials file.
- **Secrets** live in root-owned files with mode 0600, never in the repository, logs or error pages.
  - A new installation has none: it reads a public repository. One that follows a private copy has one, its read-only deploy key.
  - The certificate's key is root's as well, and readable by Caddy's group. One that an Administrator uploads lies in the service's data directory until root's run has looked at it, which is seconds, or as long as an update run that is under way takes, and the key of a signing request made on the TLS Certificate page lies there until its answer comes. No page shows a key.
  - What an Administrator enters at run time is the exception, kept as files of the service's user: a backup destination's credentials, the Active Directory account's password and the SMTP account's password. The key of the registration with Microsoft 365 is kept the same way, and nobody enters it: the service makes it.
- The service cannot change its own log. Its output is a pipe, and a root process at the other end appends each line to a root-owned file.
- Logs never contain visitor names or emails, a password, or a second factor's code. They name the visit's id and the user's id.
- Each requirement of this section is held by a test or by an assertion of the end-to-end run, and the container was walked against the CIS distribution-independent Linux benchmark as far as it fits Alpine in an LXC. The exceptions are among the trade-offs in `docs/DECISIONS.md`.

## Backups, restore and reset

The container is disposable and is never backed up as a whole: one script rebuilds it, so the database is the only thing worth keeping. Backing it up is an Administrator's choice, made on one page, and everything is off on a fresh install. While nothing of the record is kept outside the container, every Administrator's page says so in a plain notice: no backup leaves it, and nothing is audited elsewhere. A backup destination over SSH or SMB ends the notice, and so does auditing, to a syslog collector or to the SharePoint visitor log ("Auditing"). It is a notice and not an alert: a choice, not a fault. The setup checklist's step is done by the same rule.

The page has a schedule (off, or daily at a time read in the first site's time zone), a destination (this container only, SSH, or SMB), and four things by hand: Back up now, Download, Restore, Reset. A backup is due whenever the newest scheduled time has passed without one that worked, so a new schedule makes its first backup within a minute, and a failed one is tried again an hour later.

### Backups (**must**)

- One job does every backup. It writes a snapshot with `VACUUM INTO` to a file named for the weekday (`visitor-monday.db`, in `snapshots/` of the data directory), then copies that file to the destination under the same name. Seven files are kept in each place, each replacing the one of a week before, with no clean-up code. The Backups page names the last backup's file by where it lies at its destination: its path in the container, `user@host:folder/file` over SSH, `\\server\share\folder\file` over SMB. Back up now runs the same job, which is also how a new destination is tested. Download takes a fresh snapshot and sends it to the browser. A snapshot that fails leaves no file.
- **SSH.** The service makes its own key pair once with `ssh-keygen` and the page shows the public key to install on the target, so no secret is typed or displayed. The target's host key is recorded at the first successful connection (`StrictHostKeyChecking=accept-new`) and shown as a fingerprint. A host key that changes afterwards fails the copy, until an Administrator ticks "forget the recorded host key" because the target was rebuilt.
- **SMB.** The password is written once and never shown again. The copy uses `smbclient`, which needs no mount, with SMB 3 or newer and encryption required.
- The copy is done by the system's own `scp` or `smbclient`, started by the service as its own user, with a fixed path, a fixed list of arguments, an empty environment and a timeout, never through a shell. Neither program reads a configuration file, and the SMB password reaches `smbclient` in a credentials file, never on a command line.
- Every field an Administrator enters is checked against a strict allow-list before it is stored: letters, digits, dot, hyphen and underscore for host, user, share and domain, those plus the forward slash for the folder, and none may start with a hyphen. Nothing typed can become an option or a command.
- The backup settings, the key pair, the recorded host key and the SMB credentials are files in `backup/` of the data directory, owned by the service user, mode 0600. No snapshot carries them, and a restore or a reset leaves them as they are.
- A failed backup raises `backup_failed`, which clears on the next success.

### Restore and reset (**must**)

A restore replaces the database with a snapshot an Administrator uploads. A reset replaces it with an empty one: no visits, no NDA text, no enrolled kiosks, and the sites, the settings and the look as they were. Both replace the whole record, so both are hard to do by accident and impossible to do unseen:

- **An upload is checked before anything changes.** It is streamed to a file in the data directory, opened read-only with `trusted_schema=OFF`, and has to pass every test: SQLite's `integrity_check`; the kiosk's `application_id`; a schema version no newer than the running binary's; tables, indexes and triggers exactly as the migrations make them for that version; and Verify. A file that fails is deleted, the page says which test failed, and the database is untouched.
- **The swap happens at startup.** An accepted upload, or a reset, is staged as a pending file and the service shuts down gracefully; the supervisor starts it again, and startup puts the new database in place. No handler swaps a database under running requests. The old database stays where it is until the last step, one rename, so a start that is cut short anywhere is finished by the next one. A staged file that cannot be put in place is dropped with an error in the log, and the service goes on with the database it had.
- **The record says it happened.** The first event of the new database is a `restore` or `reset` event whose replaced head is the last `row_hash` of the chain it replaced. The log line names the Administrator and both heads. The one who did it can remove neither. A database that cannot be read is replaced all the same: the event names no head, the tablets enroll again, and the log says so.
- **Each asks twice.** Each has its own form and needs the service's host name typed before the button works. The browser holds the field to that name with no script, and the server checks it again before it reads the file.
- **Everyone signs in again afterwards.** A restore brings the snapshot's users with it. After a reset there are none, so the first account is made again, with its default password.
- **A restore keeps the tablets of this installation as they are.** A tablet enrolled here stays enrolled and one revoked here stays revoked, whatever the snapshot says. A tablet that only the snapshot knows stays as the snapshot has it: on an installation with no row for it, the snapshot's enrollments come back, one revoked after the snapshot among them, and it is revoked again on the Kiosks page.

What a restore cannot promise: an uploaded database whose chain was rebuilt from the start passes Verify. That is the limit stated for the chain in "The record", and the same anchors answer it: the `restore` event and the log line cannot be avoided, and a head recorded before the restore will not be found in a rebuilt chain.

### Safety copies (**must**)

Before the database is migrated, restored over or reset, the service keeps a copy of it in the data directory, named for what it preceded: `before-migration.db`, `before-restore.db`, `before-reset.db`. A newer copy of the same name replaces the older, and the scheduler deletes each after seven days.

## Perpetual automatic updates

The container updates itself, unattended, every night unless an Administrator set other days or another hour, and rolls back if the service is unhealthy afterward. There is no CI system: code is checked in the lab and pushed to GitHub. A release is a version tag on `main`; the container fetches the newest one, builds it from vendored source, and swaps it in.

Releases are not signed. What the container trusts is the repository: whoever can push to it can ship code to the kiosk. That one trust root is protected where it lives: multi-factor sign-in on the GitHub account, rules on `main` and on the release tags, a fetch that can only read, and the rule that a release tag must sit on `main`.

What a person does: run the release command, merge Dependabot's pull requests and release them, and renew the certificate once in its lifetime. Everything else stays current by itself: Alpine, Caddy, the Go toolchain and git by each run's upgrade, the standard library by a rebuild of the running release, the schema by the migrations at startup, the kiosk page by its own reload, the tablet by its MDM. Dependabot's pull requests are never auto-merged: with no CI, nothing tests one automatically.

### Releasing (**must**)

- `scripts/check.sh` is the single quality gate: formatting, `go vet`, `staticcheck`, `shellcheck`, the search for em and en dashes, the tests with the race detector, both pages played in a headless browser, `govulncheck`, the handler time budget, and a release build. It runs where Go is installed, which is a lab container and never the workstation.
- `scripts/release.sh vMAJOR.MINOR.PATCH` is the only way a release is made. It refuses a working tree that is not clean and level with `origin/main`, a `CHANGELOG.md` that does not begin with the version's section, and a tagger whose address is not a GitHub noreply address, runs the check and the end-to-end test, and only when both pass creates the annotated tag and pushes it. The tag therefore means "this commit passed". There is no Git hook. It ends by making the release's page on GitHub: named for the tag, with the release's section of `CHANGELOG.md` as the tag holds it. `scripts/release.sh page vMAJOR.MINOR.PATCH` makes that page alone, or brings it up to date, for a tag that is on GitHub.
- Modules are vendored and committed. Every build uses `-mod=vendor`.
- `main` on GitHub rejects force pushes and deletion, and tags matching `v*` cannot be moved or deleted. The kiosk does not rely on those rules alone: its fetch never forces, and a run that the fetch stops raises `update_failed`.

### Update run (**must**)

One root-run script, `deploy/update/visitor-update`, whose own comments are its steps. What has to hold of it:

- **When.** Root's minute run starts it when the schedule says so and hands it the schedule's delay: the run waits a random time of up to that many minutes first, half an hour unless an Administrator chose otherwise, so that installations do not all reach the mirrors at once. It starts within seconds when an Administrator presses Update now, and no run but the scheduled one waits. With automatic updates off it runs only then, the package upgrades included. An argument the script does not know starts nothing.
- **What it shows.** The run writes what it does, step by step, to `/var/lib/visitor-update/log`, which the Updates page shows as it is written. A credential in the repository's address is taken out before a line is written. At its end the run adds the file to `/var/log/visitor-update.log`, which keeps a year of runs.
- **How it reads.** A line of the run's own is its time and at most 60 characters, so that none breaks in a console 80 wide. A step is named by what is being done (`Building v1.2.3`), an outcome is a sentence (`Built v1.2.3 in 40 seconds.`), a release is called by its tag, and its full name is said once (`Build:`, `Installed:`). The first line says what started the run. A run that stopped names the step it stopped at, headed `ERROR:`. The last line is one of `Update completed`, `Update failed`, `Update check completed` and `Update check failed`, by which the page knows the run's end. What the tools write between the lines is theirs, and the package index is fetched without a word. The Updates page shows the notes the last run left under when it ended, in the staff pages' form of a moment.
- **A look.** Check for updates starts the same script with `--check`: it goes the way a run goes, step for step, and acts on nothing it finds. It says what a run would bring, and ends as completed when it got to its end, whatever it found: a look raises no alert and clears none. A run that finds nothing newer does what a look does, in about a second.
- **The packages.** `apk upgrade --available` from the official repositories, and a restart of Caddy when its program file changed.
- **The fetch** is of `main` and the release tags, from the repository in `/etc/visitor/repository`, a file only root reads, since an address can hold a password, else the project's own: over HTTPS with no credential, or over SSH with a read-only deploy key and that host's pinned key. It never forces: a `main` that moved backwards or a tag that moved stops the run.
- **The target** is the highest `vMAJOR.MINOR.PATCH` tag that is on `main`, is higher than the running release, and is not recorded as failed. With none, the running release is rebuilt when the Go package changed or the processor is of another level than it was built for.
- **The build** is from a clean export, as a dedicated build user, with `CGO_ENABLED=0`, `-trimpath`, `-mod=vendor`, `GOPROXY=off` and `GOTOOLCHAIN=local`, for the level of the container's own processor on x86-64 (`GOAMD64`). Tests do not run here: they ran before the tag existed.
- **The swap.** A release is a folder of its own that holds the binary and its own Caddyfile, service script, log rotation and update script. One link, `current`, moves to it in one rename, and everything the system uses of a release is reached through that link, so the scripts and the configuration are updated, and rolled back, with the binary. What a release is made of is on the disk before the link moves, and neither a configuration Caddy refuses nor a script the shell cannot read is switched in.
- **The proof.** `/healthz` is asked through Caddy for up to 60 seconds until it answers 200 with the target's version. On failure the link moves back, and the tag is recorded as failed with the Go that built it, so that only a higher tag, or a rebuild with another Go, is tried after it. If the previous release fails the same check, a system package is the cause: the run says so and stops. On success the release before this one is kept and older ones go.
- **The outcome** goes to a root-owned status file that the service reads. A step that fails becomes `update_failed`, and so does a newest release that is recorded as failed, for as long as it is the newest: the alert means that the newest code is not what is serving. A certificate within 30 days of expiry becomes `certificate_expiring`.

The container shares the host kernel, so no update needs a reboot. A release built for a processor level starts on none below it, which a container moved to another host can meet: root's daily jobs start the update run in that one case, and it builds the running release again, at once.

A broken system package has no automatic way back: Alpine keeps only the newest version of a package. The kiosk stays down, the lobby signs guests in on paper, and a person fixes the package or waits for its fix. The records are not at risk: a package update never touches the database.

### Rules that keep updates safe (**must**)

- Migrations only add: a new table, a new index, a new column that is nullable or has a default. Nothing is renamed, dropped or changed in type, and every statement names its columns. An older binary therefore runs against any newer schema, so a rollback is safe however many releases apart the two builds are. Each migration runs in one transaction.
- `GOTOOLCHAIN=local` means Go never downloads a toolchain, and `GOPROXY=off` makes any download a build error. With cgo off a Go build runs no code from the modules it compiles, so there is nothing further to sandbox.
- The build user has no access to `/var/lib/visitor/` and no login shell, and the service user cannot write the binary or the build directories.

### Alerts

An alert is a code in `/healthz`, a banner on every Administrator's page that renders the same list, and an error in the log. While email is on and the Notifications page has an alerts address, a change of the list is mailed there ("Who is told"), and by email alone. A container that is down, or whose mail does not leave, mails nothing: a monitor can be pointed at `/healthz` at any time with no change to the code.

## Operations

- **Provisioning.** `deploy/provision/` is one idempotent script that takes an empty Alpine container to a serving kiosk; running it twice changes nothing. The container keeps no clock of its own: it shares the host's. The script installs the packages, creates the users and the data directory, notes the repository it was cloned from as the one the kiosk follows, installs what the operator brought in an optional root-only seed folder (a certificate with its key, the settings file, another repository's address, a deploy key), makes a self-signed certificate where none was brought, and runs the update script once, which builds the first release exactly as it will build every later one and puts the minute run into root's crontab.
- **Rebuild.** Create a container from the empty template, provision it, sign in as the first account, and restore the newest snapshot, which brings the users and the kiosks back; then set up the registration with Microsoft 365, the sign-in sources, the backups, how messages leave, where the log is forwarded to and where the visits are written to again, which no snapshot carries. That loses the visits since the snapshot. When the old container's disk can still be read, nothing is lost: copy `/var/lib/visitor/` into the new container before its service first starts. `deploy/README.md` has the steps.
- **Logging.** The service's log is `/var/log/visitor/visitor.log`, rotated weekly and kept for two years. Fields: time, level, request id, route, status, duration, kiosk id or user id, visit id, and of a tablet's request that brought a cookie the service does not know, that it did: a cookie that was ended here is so told from one that was lost in the browser. Caddy keeps no access log, since a search's URL can hold a visitor's name. Every line is also forwarded to a syslog collector, where the Auditing page names one ("Auditing").
- **Retention.** The scheduler purges `visitor_detail` rows older than the configured period, within a minute of their passing it or of the period being shortened. A purged visit's details live on in the scheduled snapshots for seven more days, in a snapshot made with Back up now while scheduled backups are disabled until a later snapshot of the same weekday replaces it, in a safety copy for up to seven, in any file an Administrator downloaded, by name and company in the mailbox of whoever was told of the visit, whole in the SharePoint visitor log for as long as the tenant keeps the item, and at the backup destination for as long as that place keeps its own history. The documented retention period has to account for the longest of these.
- **Export.** The CSV export of a date range, an Administrator's for every site and a Host's for their own, is the evidence of visitor and physical access logs that an assessment asks for.
- **Tablet replacement.** Revoke the old kiosk, enroll the new one. No data moves, because nothing of the record lives on the tablet.
- **Certificate.** Issued by the organization's own authority and imported on the TLS Certificate page, as whatever files the authority or Windows gave. The page can also generate the private key and the CSR, so that no key travels. Renewal is the same import.

## Performance requirements

The workload is a handful of visits per hour, so the targets are about a kiosk that feels instant on a modest tablet and a service that stays small.

| Budget | Target |
| --- | --- |
| Kiosk first load, total transfer | Under 100 KB compressed, with a site's full list of 1,000 suggested names in the page |
| Kiosk screen-to-screen transition | Instant, with no network request between screens |
| Requests per load of the kiosk page | 4 or fewer, the page's icon among them |
| Server handler time, 99th percentile | Under 50 ms |
| Service memory at idle | Under 50 MB resident |
| Cold start to healthy | Under 2 seconds |
| Release binary | Under 30 MB |

The first load and its requests are counted without what an Administrator uploaded: a logo and a background are asked for after the page is drawn and are kept by the browser for good.

How to meet them (**must**):

- Static assets are embedded in the binary and served under `/static/{version}/` with `Cache-Control: public, max-age=31536000, immutable`. A new release busts the cache with no hashing step and no build tooling. The stylesheet, the one asset an Administrator can change, is served the same way under `/look/{look}/`.
- HTML is served `no-store`.
- Caddy handles compression and HTTP/2; the Go service does neither. HTTP/3 is off by default: Chrome does not use it with a certificate from a private root, and it would open UDP 443 for no effect.
- The check script enforces the handler time and the binary size as absolute budgets, with no stored baselines.

## Repository and testing

One repository holds the service, the frontend, the deployment scripts and the lab harness, so a single commit describes the whole system. `cmd/visitor` only wires; `web/` is the embedded frontend; `migrations/` the numbered schema; `deploy/` what runs on the container; `scripts/` the gate, the release and the lab. The packages of `internal/`:

| Package | Job |
| --- | --- |
| `visit` | Domain types, validation, canonical serialization, hashing. No I/O |
| `brand` | The application's name, written once. It imports nothing |
| `atomicfile` | Replaces a settings or secret file so that a reader sees the old content or the new, never part of a file. It imports nothing |
| `store` | SQLite access, migrations, Verify; the only importer of the SQLite driver |
| `settings` | What an Administrator set: read, validated, held for every request, changed in one place |
| `kiosk`, `admin` | The guest's handlers, and the staff's |
| `auth` | The sign-in sources and the second factor; the only importer of the OIDC and LDAP modules |
| `m365` | The one registration with Microsoft 365: the certificate it proves itself with, its token, and its calls to Microsoft Graph |
| `email` | A letter made a message, and the two ways it leaves: Microsoft 365 and SMTP |
| `backup` | Copies a snapshot to SSH or SMB; the only package of the service that starts another program |
| `certs` | Reads, checks and makes certificates; the only importer of the PKCS #12 module |
| `system`, `apply` | What an Administrator asks of the container, and root's own run that decides it |
| `media` | The uploaded logo and background: checked, kept as files, served as images |
| `web` | Middleware, the health route, the alerts, the theme and its stylesheets |
| `sched` | The scheduler |
| `notify` | Who is told of what: follows the record's check-ins, the expected guests and the alerts, and hands each letter to `email` and each notification to `m365` |
| `audit` | Where the log is forwarded to and where the visits are written to: the sender that takes every line of the log to a syslog collector, and the follower that keeps a list in SharePoint up to the record |
| `oidctest`, `ldaptest`, `smtptest`, `syslogtest`, `browsertest` | Stand-ins and the browser driver for the tests and the lab; never in the binary |

Code standards (**must**):

- Packages are small with one clear job.
- Errors are wrapped with context and handled once. No panics outside `main`. No global mutable state.
- Every exported identifier has a doc comment. Comments explain why, not what.
- Handlers depend on small interfaces, so tests run against a real in-memory or temp-file SQLite database, not mocks.
- Shell scripts are POSIX `sh`, pass `shellcheck`, and start with `set -eu`.
- No em dashes or en dashes anywhere: code, comments, templates, guest-facing text or documentation.
- Dependencies point one way. `kiosk` and `admin` never import each other, and each holds the store through a small interface of its own that lists everything it can do to the record. `cmd/visitor` is the only place that wires concrete types together. `cmd/visitor/rules_test.go` holds the whole direction, the "only importer" rules above, `os/exec` to `backup` and `apply`, and `go.mod` to the dependency budget; a new package is decided there.

Done means demonstrated (**must**): a requirement of this guide counts as met when a test or a step of the end-to-end run shows it, not when the code for it exists. The tests are named for what they prove, and they run against the real thing wherever one fits in a test: a real SQLite file, a stand-in directory that speaks LDAP over TLS, a stand-in identity provider, a stand-in mail server that speaks SMTP over each kind of connection, a headless Chromium for the two scripts, and root's run in a container made of folders. What must stay proven:

- every route, with its negative cases, and every staff route as each role, as a disabled user and as nobody;
- the canonical serializer against its golden vectors, the triggers, and each thing Verify detects;
- each sign-in source, the attempt limits, the first account and the second factor against RFC 6238's vectors;
- one refused restore upload per check, then an accepted restore and a reset;
- an upgrade from version N-1 to N and back, with the chain verified each time;
- a purge, by a search for the purged name in the bytes of the database file and its write-ahead log;
- the handler budget, timed against a record of 5,000 visits;
- every form a certificate comes in, with fixtures the tests make and never commit;
- a message to the byte, every letter against the rules of its HTML, and each way out with what its server refuses;
- who is told: each rule of whom an arrival is for, a way out that fails and comes back, email turned off and on, and a restore;
- both pages' scripts, played in the browser, and each script's line budget;
- the deployment itself, by the end-to-end run below.

What no lab shows is listed in `docs/DECISIONS.md` under "What the lab cannot show", and what an organization settles before production under "Before production". The code waits for none of it.

## Lab test harness

The harness has API access to a lab Proxmox host and uses it to create, test and destroy containers. All building and testing happens there, so the workstation needs only git, a POSIX shell, SSH and curl. The harness gives each container a throwaway SSH key at creation and works in it over SSH.

| Command | What it does |
| --- | --- |
| `scripts/lab/check` | Runs `scripts/check.sh` in a Debian builder container with the Go release that `go.mod` names |
| `scripts/lab/go` | Runs one Go command in the builder against the working tree and brings the changed files back |
| `scripts/lab/run` | Runs one shell command in the builder against the working tree |
| `scripts/lab/e2e` | Proves the whole deployment in fresh Alpine containers, then destroys them. About seven minutes |
| `scripts/lab/show` | Leaves one kiosk running with the working tree's build: provisioned once, then brought to each new build by its own update run, with its record, users and settings kept. `--new` starts it over |
| `scripts/lab/reap` | Destroys any harness container older than 24 hours, and with `--all` every one |

The end-to-end run provisions each of its kiosks from an empty template with the script an operator runs. The builder plays everything around them: a bare Git repository in place of GitHub, a throwaway certificate authority, a stand-in for Entra ID and the tenant behind it, its mailbox included, a stand-in Active Directory over LDAPS, a stand-in mail server over STARTTLS, and a small Go program, `scripts/lab/driver`, as a staff browser and a lobby tablet. A second container offers an SSH account and an SMB share that requires encryption. The run tells four stories at one time, each on a kiosk of its own: the updates, a day of work, the rebuild from a backup, and the setup from a clone alone. A story waits for another only where it needs what the other made. Together they show:

1. **Updates:** a good tag deployed; a broken one rolled back, not built again, and the alert raised; a tag that is not on `main` ignored; a fixed tag deployed and the alert cleared; a rebuild for a changed Go.
2. **A visit and the transport:** a check-in and a check-out over HTTPS, the chain verified, and the container as it is meant to be: TLS 1.3 only, the redirect, no forged client address, no secret or log the service's user can reach, nothing listening but Caddy.
3. **Staff:** the first account held to its password change, the registration with Microsoft 365 set up with a certificate the kiosk made, both directories turned on, a person of both as one account, a Host who sees their own site and is refused another, an expected guest checked in from the tablet, the site's groups of both directories among the suggestions.
4. **Who is told:** by SMTP, a test message, the person visited told of a scheduled guest and of the arrival, and a front desk told of a guest for nobody the site knows; through Microsoft 365, a test message, the person a walk-in names, and the alerts address told of an alert raised and cleared; in Teams, a test notification to an Administrator of Entra ID, the person a walk-in names told beside the email, and a person the app is not installed for, who is counted, raises no alert and is told by email all the same.
5. **The log forwarded:** over TLS to a collector of a private authority, the line of the save itself arriving under the kiosk's name, and what an Administrator does next a moment later.
6. **The visitor log:** turned on for a list of a site the registration may write to, a guest's item made within the minute of the check-in with what the export has, and the item following the check-out.
7. **Backup and rebuild:** a snapshot arriving over SSH and SMB, the kiosk destroyed, a new one provisioned and restored, and the chain verified against the head recorded on the first.
8. **Again, and the budgets:** provisioning once more changes nothing; a reset; memory at rest and a cold start held to their budgets.
9. **Setup as the main page says:** a kiosk set up from a clone alone, with no key, certificate or settings.

Guardrails (**must**):

- Lab settings (API URL, certificate fingerprint, token, node, storage, bridge, VMID range, templates) come from a `.env.lab` file that is in `.gitignore`. Nothing about the lab is committed.
- The scripts refuse to run unless the API host is the one the file allows and its certificate has the recorded fingerprint. Production Proxmox clusters are never a target.
- Every container the harness creates carries the tag `visitor-kiosk-lab` and a VMID inside the configured range. The scripts refuse to stop, modify or destroy anything without both. The lab has no resource pools and its token is not limited to these containers, so this is the whole fence.
- The end-to-end run destroys what it created on exit, including on failure or interrupt.
- Two containers are kept between runs: the builder, and the one kiosk that `show` leaves running. `reap` removes both once they are a day old, and the next run makes them anew, the kiosk with an empty record. The builder plays GitHub and the PKI for the kept kiosk in a folder of its own, which no end-to-end run touches.
- Proxmox's Alpine template has no SSH server, so the harness makes its own lab template once: the official file, held to the checksum Proxmox publishes, plus an SSH server, and with its DHCP client set to ask for a lease by the card's address alone. It is the one file the harness keeps on the host's template storage: making it anew removes the one before.
- Every lab container has a MAC address derived from its VMID, and the lab template's DHCP client identifies itself by that address alone. A container created again under the same VMID therefore gets the same lease, and the lab holds one lease per VMID however often a run is repeated. The harness reports a VMID that comes back with a different address. A production kiosk is made from the official template.
- Lab runs never use production secrets.
- Whoever works on the code runs `scripts/lab/check` before any commit that changes code, `scripts/lab/e2e` before any commit that changes `deploy/`, and `scripts/lab/show` after every commit.
