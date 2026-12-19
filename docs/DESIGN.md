# Belvedere: mission and design guide

Belvedere is a visitor check-in kiosk. Self-hosted guest management. At your service.

## Mission statement

Every guest who walks through the door is welcomed in under a minute, is shown plainly what they are asked to keep confidential, and can trust that their information is handled with care.

The organization gets a tamper-evident record of who visited, when, who hosted them, and exactly what they agreed to.

The system that does this is small enough for one person to understand completely, and it keeps itself current and secure without hands-on maintenance.

## How to use this guide

This guide states the current design as one consistent whole: each change is written where it belongs, as if it had always been there. Requirements marked **must** are binding. Where the guide says **verify**, check the mechanism against current upstream documentation or source code before relying on it. If a requirement conflicts with what upstream supports, stop and raise the conflict instead of working around it.

The guide records what the code cannot express: the purpose, the boundaries, the design choices and the invariants. It does not repeat what the code states and a test enforces. The schema is in `migrations/`, the staff routes are one table in `internal/admin`, the packages and what each may import are one table in `cmd/visitor/rules_test.go`, the update run's steps are in its script, and each package describes its purpose in its package comment.

`docs/DECISIONS.md` records the reasons: what was chosen over which alternative, the trade-offs accepted, what was left out, and what remains to be settled before production. A **must** is never weakened without an entry there. `README.md` covers setup, `deploy/README.md` is the operator's reference, and `CLAUDE.md` repeats the rules that apply to every change.

### What to read for a change

Every change: "Scope and principles", the "Service rules" or the "Frontend rules", and "Code standards" and "Done means demonstrated" in "Repository and testing". Then the sections for the kind of change:

- **The guest's page:** "Frontend rules" (every page and the tablet's pages, theme and branding), "Guest flow", "Kiosk trust", the kiosk rows of "Routes" and "Limits", and "Performance requirements".
- **A staff page:** "Frontend rules" (all four groups), the pages in "Routes", the roles in "Staff access", "Web hardening", and the section on the page's subject.
- **The record and the store:** "Service rules", "The record", "Expected guests", "Rules that keep updates safe" (migrations), and Retention in "Operations".
- **Sign-in and the directories:** "Staff access", the sign-in rows of "Limits", and "Microsoft 365" for Entra ID.
- **Microsoft 365, email and Teams:** "Microsoft 365", "Email", "Notifications", and their rows of "Limits".
- **Auditing:** "Auditing", what the chain proves in "The record", and Logging in "Operations".
- **Settings and appearance:** "Configuration", "Limits", theme and branding in "Frontend rules", and uploads in "Web hardening".
- **The web server and certificates:** "Host and process", "Network", "Configuration", and Certificate in "Operations".
- **Backups, restore and reset:** "Backups, restore and reset", "Configuration" (what a snapshot contains), and "Kiosk trust" (keys after a restore).
- **Updates and releases:** "Perpetual automatic updates", "Baseline", and "Host and process".
- **Provisioning and deploy:** "Operations", "Configuration" (`visitor.env`), "Network", "Host and process", and the end-to-end run in "Lab test harness".
- **Tests and the lab:** "Repository and testing", "Lab test harness", "Releasing", and "Performance requirements".

## Scope and principles

Version 1 covers check-in, NDA acceptance, check-out, expected guests, notifications to the person a guest visits, auditing to a syslog collector and to a SharePoint list, and staff pages for lookup, export, backups and administration, for all of an organization's sites from one instance. Staff are either Administrators, who have access to everything, or Hosts, who have access to the visits of the sites assigned to them. Staff sign in through Entra ID, through Active Directory, or with a local account.

Out of scope for version 1: offline queuing, badge printing, photo capture, invitations sent to a guest, SAML, and any native Android code.

Principles, in priority order when they conflict:

1. **Integrity of the record.** A visit record is never silently altered or lost.
2. **Security by subtraction.** Every dependency, port, feature, and stored field has to justify itself. The default answer is to leave it out.
3. **Hands-off updates.** The container keeps itself current, unattended, with automatic rollback. Shipping a release takes one command.
4. **Respect for the guest.** The flow is fast, the wording is plain and warm, and the kiosk collects only what the organization needs.
5. **Boring technology.** Standard library first. No frameworks, no build chain for the frontend, no plugins.

Simplicity is how these principles are kept (**must**): one mechanism per job, and the smallest mechanism that does the job. Before adding a table, a route, a setting, a script or a background job, look for a way to meet the requirement with what already exists.

Dependency budget (**must**): the Go service uses the standard library plus exactly six direct third-party modules:

- `modernc.org/sqlite`, pure-Go SQLite;
- `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`;
- `github.com/go-ldap/ldap/v3`;
- `rsc.io/qr`, which renders the two-factor authentication key as a QR code and has no dependencies;
- `software.sslmate.com/src/go-pkcs12`, which reads a certificate supplied as a PFX file.

Their transitive dependencies are vendored. Tools pinned in `go.mod` do not count toward the budget. The frontend contains no third-party code. A new dependency requires an entry in `docs/DECISIONS.md` first. `cmd/visitor/rules_test.go` enforces the budget for `go.mod`.

## Baseline

The container tracks Alpine's `latest-stable` release and installs Go, Caddy and git from Alpine packages, so new releases of each arrive without intervention. `go.mod` declares `go 1.27`, the oldest Go version the code requires. The following rules apply (**must**):

- The binary embeds the time zone database (`import _ "time/tzdata"`), so a site's midnight, which is computed in the site's time zone, does not depend on a package of the container.
- `modernc.org/sqlite` requires the exact version of `modernc.org/libc` that its own `go.mod` pins. `libc` is never updated by itself, and Dependabot is configured to ignore it.
- `staticcheck` and `govulncheck` are `tool` dependencies in `go.mod`. They are vendored and run with `go tool`.
- The race detector requires glibc, so the tests run in a Debian container in the lab, never on Alpine.

## Architecture

A tablet in kiosk mode loads a web app from one unprivileged Alpine LXC container. Caddy terminates TLS and proxies requests to a single Go binary, which contains all application logic and owns a SQLite database. No part of the record is stored on the tablet: its browser stores the tablet's enrollment (a cookie and a key) and nothing else. All sites share the one instance. Each tablet is enrolled to one site, and every record carries that site's code.

| Component | Choice | Notes |
| --- | --- | --- |
| Tablet | Android, locked to one URL in a kiosk browser | Managed and updated by MDM. No app code on the device. |
| Container | Unprivileged Alpine LXC on a Proxmox host | Has its own hostname. 2 vCPU, 1 GB RAM, 4 GB disk: the build that runs inside the container determines the size, and the service itself uses about 20 MB. |
| TLS and proxy | Caddy from the Alpine package repository | Stock build without plugins, so `apk` can update it. Listens on 443 and redirects 80. |
| Service | One static Go binary, `CGO_ENABLED=0`, assets embedded | Runs as a dedicated non-root user under OpenRC's `supervise-daemon` and listens on a Unix socket that only Caddy can access. |
| Database | SQLite, WAL mode, `STRICT` tables | One file in `/var/lib/visitor/`. |
| Kiosk frontend | Hand-written HTML, CSS and JavaScript | Rendered with `html/template`. No framework, bundler, CDN or web font. |
| Staff frontend | Same binary, route tree `/admin` | Two roles and three sign-in sources. |

### Service rules (**must**)

- Route with the standard `ServeMux` method and path patterns. Log with `log/slog` in JSON to stdout.
- Use the newest standard library APIs available in Go 1.27 instead of hand-written or third-party code: `http.CrossOriginProtection`, `os.Root`, `crypto/rand.Text` for tokens, `signal.NotifyContext`, `sync.WaitGroup.Go`, `slices` and `maps`, and `testing/synctest` for anything time-dependent.
- Pass `context.Context` as the first argument through every request path and every database call.
- Open the database twice through `database/sql`: one write handle limited to a single connection, whose transactions start as IMMEDIATE transactions, and one read-only pool.
- SQLite runs with `journal_mode=WAL`, `foreign_keys=ON`, `secure_delete=ON` and the kiosk's own `application_id`. These are fixed. By default `synchronous` is FULL, the busy timeout is 5 seconds, and the page cache size and the checkpoint size are SQLite's own defaults. An Administrator can tune these four on the Database page, within fixed values that exclude `synchronous=OFF`. Changes take effect at the next start.
- One in-process scheduler runs all periodic work. Every job brings the state up to date with the current time, is idempotent, and runs once at startup, so a job missed while the service was down is caught up with no extra code. A job that fails, including by a panic, is logged and retried one minute later. The failure stops neither the jobs after it nor the service. Jobs that call another server can block for as long as that server does not respond, so they run after the jobs that do not.
- Security headers are set in one Go middleware, not in Caddy, so they are tested with the handlers.
- The server sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` and `MaxHeaderBytes`, and wraps every request body in `http.MaxBytesReader`.
- On SIGTERM the server stops accepting connections, drains in-flight requests, checkpoints the WAL and closes the database.
- Startup is the only code that opens the database. It applies a pending restore or reset, then the migrations, removes any sampled index keys from the planner's statistics (`sqlite_stat4`), then verifies the hash chain, and only then starts serving.
- Settings that an Administrator saves in the database are read through one package, `internal/settings`, and take effect on the next request without a restart. No setting is required for startup: an installation with no settings serves its staff pages and shows on them which settings are not yet configured.
- `/healthz` is the only status route. It returns 200 while the process is up and the database is writable, and 503 otherwise. Its JSON body contains `status` (`ok`, or `degraded` in every 503 response and in a 200 response while an alert is raised), `version` (the build's tag and commit), `nda` (the id of the current NDA text), `look` (a name for the current stylesheets, which changes with each build and with any page content an Administrator can change), and `alerts`, a list of fixed codes: `chain_broken`, `update_failed`, `certificate_expiring`, `tls_failed`, `acme_failed`, `backup_failed`, `default_password`, `directory_failed`, `m365_certificate_expiring`, `mail_failed`, `teams_failed`, `syslog_failed`, `sharepoint_failed`. It returns no visitor data.

### Frontend rules (**must**)

The supported browsers are Chrome on the managed tablet and a desktop browser for staff, each in a version that its vendor still updates: on the tablet, Chrome 137 or later on Android 10 or later; for staff, Chrome, Edge or Firefox. Write for these browsers and nothing older.

**Every page, and the tablet's pages:**

- Plain ES modules, modern CSS (custom properties, nesting, logical properties, `dvh` units), and the system font stack. No transpiling, no polyfills, no inline scripts or styles, and no vendor prefixes except the tablet's `-webkit-tap-highlight-color`.
- Screen changes use the View Transitions API and respect `prefers-reduced-motion`. Hidden screens are `inert`. Network calls use `fetch` with `AbortSignal.timeout`, except a post from a staff page, which the server's own timeouts bound.
- On the tablet's pages, inputs set `inputmode`, `autocapitalize` and `enterkeyhint`, and `autocomplete="off"`. No visitor data is written to browser storage.
- On the tablet's pages and the Staff Sign-in page, touch targets are at least 48 px, and the tablet's layout works in both orientations. Contrast meets WCAG AA on every page.
- Each page's JavaScript is one module with a line budget: 320 lines for the kiosk page, 110 for the staff pages, and 50 for the page a device receives before it is enrolled, which stores the tablet's key. Comment lines and blank lines are not counted, and no line is longer than 100 characters. A test enforces each script's budget and the line width. If a script exceeds its budget, the design is wrong: a budget is never raised to fit code, and code is never packed to fit a budget.

**Staff pages, how they behave:**

- **Staff pages are complete without JavaScript.** They are server-rendered forms and tables, and the server has one kind of response: every change is a form post, and the response is a complete page. No route serves a page fragment.
- **One module, `web/static/admin.js`, adds what a form cannot do,** each feature enabled by an attribute: `data-live` (an element that refreshes itself every given number of seconds; with `data-tail`, an element whose text only grows), `data-confirm` (a confirmation question, in the layout's single `dialog`, before a button whose action cannot be undone), `data-copy` (a button that copies a value), `data-guard` (a form that asks for confirmation before its unsaved changes are discarded), `data-now` (a form that is submitted as soon as one of its fields changes; its submit button is shown only when no script runs).
- **A post is answered in place on the current page.** The module sends a post as the form would and updates the current page to match the response page. Unchanged nodes are not touched, so the page keeps its scroll position, a focused button keeps the focus, and another form keeps what was typed into it. A form that was typed into and differs in the response is replaced whole. A new look's stylesheet is added before the old one is removed. The browser handles a post that would discard a guarded form's unsaved changes, a search, and a link. When no response arrives, or the response is not a page of the running release, as the web server's own error is while the service restarts, the page is reloaded and nothing of the response is shown.
- **A live element is refreshed from the page itself,** which is requested again at its own URL. When no live element remains on a page, the whole page is updated from the response. A response that is a page of another release is loaded by the browser, with that release's script. Without scripts, the Updates page reloads itself every two seconds while an update run is in progress.
- **Every action has one response: its page, with one notice.** The notice says what was done or what is wrong. The layout renders it: no page renders a notice of its own, and no action navigates away without a notice.
  - The notice's slot exists whether or not it contains text, so a page has the same structure before and after an action. The notice is positioned over the top corner of the window at the end of the line (the right, in English), outside the page flow, so nothing moves when it appears. It disappears after 15 seconds, and the timer pauses while the pointer rests on it.
  - On a page shown to a user who is not signed in, the notice appears inside the page instead, between the title and the form, and stays.
  - Each action is reported once: where a page has a notice, it adds no line of its own about the same action. The results of testing the sign-in sources during a save, and the findings of a certificate's checks, are part of the notice. A save that found a misconfigured sign-in source is stored and reported as a problem.
  - A change that waits for the root job is reported once, when it is requested. The page then watches the change until it is applied and adds no second notice, unless the root job rejects the change.
  - Information that has to remain until it is read is shown inside the page: a Verify report, the findings of an integrity check, and the fact that no NDA text is published.
  - A message that has no page to appear on is shown as one statement on a page of its own: access not allowed, a visit that does not exist, a restart in progress.

**Staff pages, how they are written:**

- **A notice is a sentence in the form other software uses.**
  - A success begins with Successfully, followed by the verb and its object: Successfully saved the settings, Successfully synchronized 3 administrators and 2 hosts from Entra ID.
  - An action that failed begins with Failed to, followed by the verb and its object, a colon, and the reason: Failed to synchronize from Entra ID: the app registration is missing a permission.
  - A notice that rejects what was entered reports no action, so it names the field as its label does and says what to enter or do: must be, is required, Incorrect, Unknown, not found.
  - A second sentence is added only to say what happens next or what to do: Kiosks update within one minute, The web server restarts within one minute.
  - A notice that reports several results has a line for each, and the notice is wide enough that such a line breaks only in a window too narrow for it.
  - The same message uses the same words on every page. An action that did not do what was asked is reported as a problem, never as a success.
  - The messages on the guest's tablet, the root job's responses and the messages the service sends use the same conventional wording.
- **Text on a staff page stays on one line.** Column headings, cells, list terms, tags and the lines of a tree never wrap: the stylesheet keeps them on one line, and a table wider than its card scrolls horizontally. Labels and buttons stay on one line because they are written short enough for it, not because the stylesheet holds them, and a choice's label that is longer than its line wraps beside its box. Help text is one sentence per line, written to fit its line in a window 1,366 pixels wide: about 60 characters in a half-width card, 95 under a form, and 135 across a full-width card. Text that does not fit is shortened, or its second sentence goes on a line of its own. A label is the setting's name only, and its limit goes in the help text. Only text that the page does not write may wrap: a notice, a purpose a guest typed, an agreement's text, and a hash shown beside four other columns.
- **The staff pages are written the way an administrator's product is written (must).** Plain, impersonal and in the present tense: no first person, no figures of speech, and no account of how something came to be.
  - A page opens with one sentence that says what it configures.
  - A label names a setting with the term other products use for that field: Hostname, Port, Username, Bind DN, Bind password, Base DN, CA certificate, Directory (tenant) ID, Application (client) ID, Site URL. A field that may be left empty has (optional) in its label, and a default is written as Default: n.
  - Help text under a field is brief, one subject per paragraph: what the value is, then its limit or its consequence. A single hint under a field stays a paragraph.
  - Where a section explains two or more named items (the buttons of a form, the states of a setting, the fields of a form), the items are a table with the name on the left and the explanation on the right, the same table that lists a section's facts.
  - A list of three or more items has a comma before the last item.
  - A button is a verb and its object: Save, Generate certificate, Send test email, Test connection, Restore defaults.
  - A feature is enabled or disabled, a certificate is generated, a directory is synchronized, a person is notified, and an empty list says so in one line. The product is called by its name, the computer it runs on is the server, and the process is the service.
  - A warning says what is at risk and what to do about it.
  - The messages the service sends follow the same rules: the test email, the two messages a host receives about a guest, the alert emails and the Teams notifications.
- **The TLS Certificate page uses established PKI terminology.** Subject, Subject Alternative Names, Issuer, Validity Period, Public Key, Signature Algorithm, Certificate Chain, OCSP Stapling. A certificate is imported, validated and installed; a CSR and a self-signed certificate are generated; a CSR is discarded. A key is always a private key or a public key, never just a key, and a certificate is for hostnames and IP addresses. Section headings are in title case, labels and buttons in sentence case. A value states which state applies: expired, not valid before a date, days remaining; enabled, unavailable with what it requires, not applicable. The page's notices and the messages for certificates that fail the checks use the same terms.
- **The staff pages use one set of terms and two date formats.**
  - A person who visits is a guest. What a guest checks in at, and what an Administrator registers and revokes, is a kiosk; the hardware it runs on is a device. A guest registered in advance is an expected guest, registered by a Host for a visit date. The employee a guest visits is that guest's host, in the form, the lists, the export and the messages. The store of a guest's visits is the visit log. The second sign-in step is two-factor authentication with a verification code. The visual style of a kiosk is a theme. Check-in and check-out are the nouns; check in and check out are the verbs. The subject of the question is a U.S. person.
  - A visit's status is one of On site, Checked out, Closed by staff and Closed by system, produced by one function for the Dashboard, Visits, the visit record and the export; a guest registered in advance shows as Expected. On site is drawn as a tag on the three pages, and the other statuses are plain text.
  - Page titles, navigation entries and section headings are in title case; buttons, links, labels, column headings and statuses are in sentence case, and a count uses guest or guests to match the number.
  - A number from data has a comma between its thousands, as in the pages' own text, and a size is in whole KB below 1 MB and in MB with one decimal from there on: one function each, for every page.
  - A date reads `Dec 13, 2026` and a timestamp `Dec 13, 2026, 12:37:02 AM EST`, in the site's time zone: one layout each, the second built from the first, on every staff page. The Updates page shows the next scheduled run with its weekday, as the schedule does, and the Sites page's clock shows a time of day. A list without room for the full timestamp shows part of it: the Dashboard's list shows today's visits by time of day and earlier visits by date, and the Users list shows a last sign-in by date.
  - The guest's own page keeps its own wording.

**Theme and branding:**

- **The stylesheets contain no color values.** Every color, corner radius and shadow is a custom property of the theme, which the server writes in front of the stylesheet it serves.
  - A theme consists of a palette of ink, accent and surface colors for light mode and another for dark mode, the corner radius, and the icon drawing style. The server derives every other color from the three palette colors.
  - Muted text and field borders are mixed to a target contrast ratio, not to a fixed proportion: muted text has a contrast of 4.5 against every background it appears on, a field border 3 against the background next to it, and the red, green and amber state colors 4.5 against the surface and against their own tinted background.
  - The accent is the color of fills, outlines and icons as the palette gives it. Where it is the color of text (a link, a tag, the current navigation entry), it is mixed with ink to a contrast of 4.5 against every background such text appears on. Text on a filled button is white or near-black, whichever has more contrast with the fill, and black where neither reaches 4.5.
  - Which palette a page uses is set by the mode (light, dark, or follow the device), a setting next to the theme that no theme changes. A new installation uses the first built-in theme, in light mode.
  - A palette is rejected if its ink has a contrast under 4.5 against its surface, or its accent a contrast under 3.
  - The pages shown to users who are not signed in, and the page that enrolls a tablet, are the one exception to the palette: on every installation they use the application's own colors, navy on a light background and pale blue on a dark one, with the mode and the corner radius an Administrator chose.
- **Icons come from one library,** `web/icons/desk.svg`. The template function `icon` writes them into the page as inline SVG, drawn in the theme's colors. Icons are hidden from screen readers: the text next to an icon carries the meaning. `docs/icons/` describes the library.
- **The application is named Belvedere, and the Go code defines the user-facing name once,** in `internal/brand`. It is the name a page shows when no organization name is set, the name under which an authenticator app stores the two-factor authentication entry, the subject of a self-signed certificate generated without a hostname, and the application's name in a refusal message. The service script and provisioning write the name for the container. What an installed kiosk depends on keeps its own names: the binary `visitor`, its account, its paths, its settings and its backup files.
- **The application's logo is shown exactly as drawn.** The logo, a penguin beside the name, appears at the top of the staff navigation, with the organization's name below it, and on the page that enrolls a tablet. The mark, the penguin alone, is the favicon of every page. No theme styling is applied to either. Each has one drawing for a light background and one for a dark background: when the mode is light or dark, the matching drawing is shown, and when the mode follows the device, the device chooses, as with the organization's logo. One template renders both for every page. The guest's page shows the organization's logo and none of the application's, and the attention page, which a guest may see, shows neither. `docs/brand/` describes the files.
- **Users who are not signed in see the application's picture beside the page.** The window is split into two halves. The left half holds the page: the organization's name, the page title and the page content, at most one form wide, centered in its half, with no card around it. The right half holds the picture: a bridge at sunset under the logo and the line At your service, the same in every theme and mode. The picture is shown in full, as large as its half allows, centered, on its own background. In a window narrower than 880 pixels, or 560 pixels high or less, the picture is hidden: the logo appears above the page, which starts at the top. The page shows the logo nowhere else, because the picture contains it.

## Guest flow

The kiosk page is one HTML document that contains all six screens. A typed check-in moves through four of them with no network request between them, and the whole visit is sent in a single request at the end. A check-in should take under 60 seconds, not counting the time spent reading the NDA.

1. **Welcome.** Two buttons: Check in and Check out. Above them is the organization's logo if one was uploaded, otherwise a welcome heading, followed by a welcome message if one is set. Every screen shows the background chosen by an Administrator: none, a solid color, a picture, or a silent looping video.
2. **About you.** Full name, company (optional), email (optional), who you are visiting, purpose of visit, and US person status. An expected guest taps I am expected instead of typing.
3. **Agreement.** The current NDA text under a heading that an Administrator can set, with the guest's name and company below it and one large I agree button. The button is enabled once the end of the text has been displayed. There is no typing and no signature.
4. **Done.** A thank-you message that names the host. The screen returns to Welcome after 10 seconds.

Kiosk behavior (**must**):

- **Idle reset.** A screen that contains entered data returns to Welcome after 60 seconds without a touch or a scroll, so the next guest never sees the previous guest's details. The Agreement screen allows 5 minutes, because a guest who reads carefully does not touch the screen.
- **Staying current.** The page polls `/healthz`. While idle on Welcome, it reloads when the server's build, appearance or NDA id differs from what the page shows, and when the page is an hour old. While a guest is partway through, a new NDA text is loaded into the page in place, so the guest keeps what they typed. A guest on the Agreement screen is notified that the text was updated and reads it to its end again. A new text appears within 30 seconds.
- **Suggested names.** The suggestions for who you are visiting are a `datalist` in the page. The browser filters it without script and without a request. It contains the site's people (the members of the directory groups selected for the kiosk's site, plus the Hosts assigned to that site), by display name only, at most 1,000. The record stores the text of the field, whether it was selected from the list or typed.
- **I am expected** lists the site's expected guests for today by first name and last initial. Tapping one fetches that guest's name, company, host and purpose and fills in the form. The guest then answers the US person question and agrees. If the host already answered that question, the guest is not asked: the tap leads directly to the agreement, with a Back button to the form for corrections. The response to the tablet indicates only that an answer exists, never the answer itself. Anyone in the lobby can tap a name and see those four fields.
- **Before the kiosk page.** Until an NDA text is published, `GET /` shows an enrolled tablet a neutral "this kiosk needs attention" page in the installation's theme, which checks again every minute. A device that is not enrolled gets the enrollment page: the application's logo and colors, the field for the one-time code, and a line that directs a guest who sees it to the host or the front desk. If a browser holds a tablet's key but has lost its cookie, the enrollment page obtains a new cookie automatically and the kiosk page loads ("Kiosk trust").
- **One window.** A tablet in landscape orientation running the page in a browser tab leaves a viewport of about 1,280 by 620 pixels. Every screen fits entirely in that viewport. Only the agreement text and a list of names longer than the window scroll. In that viewport About you has two columns of fields, with I am expected next to its title and the US person question and its two answers on one line. In a window too narrow for two columns it has one. The site's code is shown in a corner of the window.
- **Wording** is warm and direct, without legal boilerplate outside the NDA itself.

### Check in

The kiosk generates the visit id with `crypto.randomUUID()` and sends the visit as `PUT /api/visits/{id}`. The id is the visit's key, so the request is idempotent: a retry finds the visit already stored, receives the same body with status 200 where the first request received 201, and changes nothing. The response contains only data that the request itself sent, so sending another visit's id reveals nothing about that visit. There is no idempotency header, column or lookup.

The request includes the NDA version that the guest was shown. The server rejects a version that is not current, and the kiosk then loads the new text, so no one agrees to a text that has been replaced.

Tapping I agree is the acceptance. The check-in event records the NDA version, the server's time, the site, the kiosk, and a digest of the visit's details. The digest commits the record to the name and company exactly as the Agreement screen displayed them. The record view states it in plain words: "Jane Doe of Acme agreed to NDA version 3 at NYC on" and the date and time of the check-in.

### Check out

Check-out takes two taps and under five seconds: tap Check out, then tap your name.

- The list shows the site's open visits for today as large buttons, most recent first, by first name and last initial. If two visits have the same label, both also show their check-in time. When there are more than 12, a search box filters the list.
- The list never shows a company, a host or a full last name. Anyone in the lobby can check out any visit that is open today.
- Tapping a name checks the visit out immediately. The Done screen offers Undo for 5 seconds. The server accepts the undo only from the same kiosk and within 15 seconds, and records it as a `check_out_undone` event.
- A Host or an Administrator can close an open visit from the staff pages. This is recorded as a `staff_check_out` event, and the log records who did it.
- The service closes a visit with an `auto_close` event if the visit is still open at midnight in its site's time zone, or when its site is removed. Reports and exports show these visits as closed by the system, and a staff check-out as closed by staff, never as a guest's check-out.

### Expected guests

A Host enters a guest before the visit: site, day, name, company, the person visited, and purpose, and, if the Host knows them, the guest's email address and the answer to the US person question. Nothing is sent to the guest. On the day of the visit the guest finds their name on the tablet, and the check-in that follows is the same as any other check-in.

- An expected guest is not part of the record and is not in the chain. It is a form filled in ahead of time. Until it is used, it can be deleted and entered again.
- **The person visited** is selected from the site's people. The form lists at most 20 people of its selected site: those whose name, user principal name or email address contains the text of the Host field. Find host, a button that posts the form as it is and shows it again, searches for them without script. The form lists each person by name, followed by their user principal name or, if they have none, their email address, so that two people with the same name can be told apart. The list is a `datalist` that the browser filters further without script.
  - The entry stores the selected person as they were at that time: the name, the email address, the user principal name and the object ID in Entra ID. The record stores only the name, in the same way as a name a guest types at the tablet.
  - Text that matches none of the site's people is stored as a free-text name. A name shared by two of the site's people is rejected until one of them is selected. Where the two have neither a user principal name nor an email address to tell them apart, the form cannot offer a choice, and the name is stored as a free-text name.
  - Text written as the form lists a person, with an address in parentheses after the name, that matches none of the site's people is rejected, as is an option for a person of another site: stored as a free-text name, it would show the address on the tablet.
- **At check-in.** The check-in identifies the expected guest it came from, and the server deletes that row in the same transaction that stores the visit. An unused row is deleted after midnight of its day in its site's time zone.
- If the guest enters at the tablet the same person that the entry holds, the same transaction stores that person, and the user who entered the guest, alongside the visit in `visit_person`. This row is used for the arrival notification. It is not part of the record or of its chain, and it is deleted after one day.
- **The US person answer.** If a check-in sends no answer to the US person question, it takes the answer from the entry it names, read in the transaction that stores the visit. If the entry has no answer, or no longer exists, the server rejects the check-in and the tablet asks the guest. An answer given by the guest belongs to the visit, regardless of what the entry holds. An entry supplies its answer only when the check-in's name matches the name the entry holds: if the name in the form was typed over, the guest is asked the question.
- **The email address.** If a check-in names an entry and sends no email address, it takes the entry's address, read in the same transaction and, like the US person answer, only when the name matches the name the entry holds. An address typed by the guest belongs to the visit. No kiosk route returns the entry's address, so the email field on the tablet stays empty.
- **The notification.** The person visited is notified immediately that a guest is scheduled, through each notification channel that is enabled and can reach them ("Notifications"). The page's response states who is notified and through which channel. For each channel, the entry records that its notification is pending until it has been sent.

## The record

The record is an append-only event log. Nothing is updated in place. `migrations/` defines the schema:

- `event` is the log. `visitor_detail` holds the personal data of one visit, with its salt, and `nda_version` every NDA text ever published, with its SHA-256.
- `kiosk`, `site`, `user`, `user_identity`, `user_site` and `admin_session` hold the enrolled tablets, the sites, every user who can sign in, each directory's own identifier for a person, the sites assigned to a Host, and the signed-in staff.
- `site_person` holds the people of each site as the most recent sync of its directory groups found them: name, email address, user principal name, object ID in Entra ID, and the account whose identity the person's entry is. The entries of one account are one row, and a Host linked to a row is listed as that person. `expected_guest` and `visit_person` are described in "Expected guests".
- `setting` holds one row per setting saved by an Administrator, plus internal state: the position each notification channel has reached in sending arrival notifications, the alert list that was last notified, the users Teams rejected in the last seven days, and the position the SharePoint visitor log has reached in the record.
- `directory_person` is not used: nothing reads it or adds to it, and the schema keeps it because migrations only add.

Event types: `check_in`, `check_out`, `check_out_undone`, `staff_check_out`, `auto_close`, `purge`, `restore`, `reset`, `publish`.

There is no `visit` table. A visit consists of its events. Its state is derived from its newest state-changing event, and the state-changing types are all the types listed before `purge` above. The visit is open when that event is `check_in` or `check_out_undone`. A unique index on the visit id of `check_in` events makes check-in idempotent.

Integrity rules (**must**):

- `row_hash` is SHA-256 over `prev_hash` plus the canonical serialization of the row.
- The detail digest is SHA-256 over the canonical `visitor_detail` row, so the chain commits to what the guest entered and agreed to. The row contains a salt of 16 random bytes, generated at check-in and deleted with the row. After a purge, the digest left in the chain therefore cannot be used to confirm a guess about who visited.
- Publishing an NDA text stores the `nda_version` row and appends a `publish` event in one transaction. The event contains the SHA-256 of the text, so the chain commits to every text a guest agreed to. No text is copied into the chain or into a visit's rows: a check-in references its version by id. If the record has no `publish` event, the service appends one for each of its versions at the next start.
- Triggers reject `UPDATE` and `DELETE` on `event` and `nda_version`, and `UPDATE` on `visitor_detail`. A detail row is written once and deleted once.
- The retention purge deletes the `visitor_detail` row and appends a `purge` event in one transaction, then checkpoints the write-ahead log into the database file. The chain stays intact and shows that a record existed and was purged, and because of `secure_delete` neither file contains any byte of the deleted row.
- Timestamps are server-side UTC, displayed in the site's time zone. Client clocks are never trusted.
- **Verify** checks every link of the chain, the digest of every detail row that still exists, that every visit without a detail row has a `purge` event, and the text of every NDA version against its `publish` event. For a visit the first `check_in` event is authoritative, and for a version the first `publish` event: Verify reports any second one as a problem. Verify also reports a row that is not stored in the form the service writes: a time in another notation, an empty text or a zero where the service writes no value, or a salt in capital letters. Verify runs at startup and when an Administrator requests it. A failure raises `chain_broken` and never stops the service: the lobby keeps working and new events continue to be appended.

What the chain proves: a change to any row is detected unless every later hash is also recomputed, and an attacker with write access to the database file can do that. For this reason the chain head (the last sequence number and its `row_hash`) is recorded in places where the service cannot later rewrite it: the scheduler logs it once a day, the Verify page displays it, and every printed visit record includes its own row hashes. Verify accepts a recorded head as an optional input and reports whether the chain contains it. When the log is forwarded to a syslog collector ("Auditing"), the daily line with the chain head is recorded outside the container as well.

**Canonical serialization.** Hashes are computed over one exact byte format, so that any future implementation can verify old records. The format is the ASCII prefix `v1`, followed by each field in the column order documented in `internal/visit`. Each field is written as its UTF-8 byte length in decimal, a colon, and the bytes. Integers are decimal text, times are RFC 3339 UTC to the second, booleans are `0` or `1`, raw bytes are lowercase hex, and a null has length `-1` and no bytes. Golden test vectors for the format are committed and never change.

**The visit record.** The staff view renders a print-styled page for each visit: the exact NDA text of its version, the visitor's details, the acceptance statement, the time, site and kiosk, and the record's hashes. Printing the page to PDF from the browser produces the file copy. There is no PDF library.

## Interface specification

The routes, settings and limits are the contract. Changing one of them requires an entry in `docs/DECISIONS.md`.

### Routes

Routes available to a tablet and to any client on the network:

| Method and path | Caller | Purpose |
| --- | --- | --- |
| `GET /` | Kiosk | The kiosk page, the attention page, or the enrollment page |
| `POST /enroll` | Kiosk | Exchanges a one-time code for the kiosk cookie, and submits the browser's public key |
| `POST /enroll/key` | Kiosk | Exchanges a signature made with that key for a new kiosk cookie |
| `PUT /api/visits/{id}` | Kiosk | Check-in |
| `GET /api/visits/open` | Kiosk | Today's open visits at this site: id, first name, last initial, check-in time |
| `POST /api/visits/{id}/checkout`, `.../checkout/undo` | Kiosk | Check-out, and undoing a check-out |
| `GET /api/expected`, `GET /api/expected/{id}` | Kiosk | Today's expected guests at this site: id, first name, last initial. For a single expected guest: name, company, host, purpose, and whether the host has answered the US person question |
| `GET /static/{version}/{file}` | Any | Embedded assets, cached as immutable |
| `GET /look/{look}/{file}` | Any | A stylesheet preceded by the theme's rules, cached as immutable under the look's name |
| `GET /media/{file}` | Any | An uploaded logo or background, served under a name derived from its content and cached as immutable |
| `GET /healthz` | Any | Status, build version, NDA id, alerts |
| `/admin/login`, `/admin/login/oidc`, `/admin/callback`, `/admin/logout` | Any | Sign-in with a username and password or through Entra ID, and sign-out |

The staff routes are defined in one table, `routes` in `internal/admin`, and each route names the role it requires. Staff means a Host or an Administrator. A Host gets responses only for the sites assigned to them: a visit or an expected guest at another site returns not found. Admin means an Administrator only. A test checks the table against a second table that lists what each role must get, and fails for any route that has no decision.

The Dashboard, Account, Visits and Expected pages are for Staff. Every other page is for an Administrator only. Where a page's subject has a section of its own, that section says what the page shows.

| Page | What it does |
| --- | --- |
| Dashboard | Today's activity at the user's sites as three numbers, and a single list of the current state of the day: every guest on site and every guest still expected today. If the list has fewer than twelve lines, it is filled with at most four guests expected on the following days, and then with the most recent visits that ended. For an Administrator, the setup checklist, until every step is done or the checklist is dismissed |
| Account | The user's own local password, and the second factor of an account that signs in with a password |
| Visits | Search, the visit record, closing an open visit, and CSV export of a date range |
| Expected | Expected guests: list, add, remove |
| Agreements | View and publish the NDA text; the heading shown above it on the tablet |
| Kiosks | Enroll and revoke tablets |
| Visit Log Integrity | The chain head, and Verify. Labeled Integrity in the navigation |
| Backups | "Backups, restore and reset" |
| Users | A table of the accounts, at most 100 of them, that fits a 1,366-pixel-wide window without horizontal scrolling. Under each name are the account's sign-in names (which distinguish two people with the same name), its sources, its email address and its last sign-in. A search box filters the table by name, username or email address, and finds the accounts beyond the first 100. A local account's role and a Host's sites are saved as soon as they change. Reset clears the second factor, and Disable and Enable each take one click. Edit opens a panel next to the row with a local account's email address and a new password. The page also creates local accounts, and shows Sync directories while a directory is a source. An Administrator's own row behaves like any other row, except that its role is locked and it has no working Disable button |
| Authentication | Entra ID and Active Directory, each with its two groups, and for each site the group that its tablet takes name suggestions from; Sync directories while a directory is a source |
| Microsoft 365 | The single registration ("Microsoft 365"): the cloud, the tenant and the application; the certificate, which is generated here, downloaded for upload, and renewed; the permissions; Test connection; the Teams app, for download. Next to the registration form are the setup steps in the Microsoft Entra admin center, and with the Teams app the steps in the Teams admin center: one step per line, in the admin center's own navigation and labels, with a link to the admin center of the selected cloud |
| Notifications | The delivery method, the From address, the alerts address, and a test message to an entered address, with its result ("Email"). Whether people are notified in Teams, the number of people for whom Teams rejected a notification in the last week, and a test notification to the user's own Teams ("Notifications") |
| Auditing | Log forwarding and the SharePoint visitor log, each with its settings and its state ("Auditing"). For the visitor log: the columns the list must have, shown as a tree under the list name (one column per line: its internal name, its type and its content), whether SharePoint is accepting the visits, and if not, since when and why, and a check of the list |
| Sites | Add a site, name it, set its time zone and its front desk's email address, and remove a site at which no tablet is registered. The form that adds a site never changes an existing one: a code that a site already has is rejected |
| Settings | The organization's name, the public address, the retention period |
| Appearance | The mode, a built-in or custom theme, the welcome message, the background and the logos, each saved separately |
| Web Server | TLS versions, key exchange groups, cipher suites, HTTP/3, compression, the names it answers to |
| TLS Certificate | The active certificate; certificates from Let's Encrypt, tested, issued and renewed automatically; import of another one as PEM, DER or PKCS #12; a self-signed certificate; a private key and CSR generated here |
| Updates | The running release, the last update run and its output as it is written, a link to the release's changelog on GitHub, the schedule, Update now, Check for updates |
| Database | The database file's properties and tuning, manual maintenance (check, checkpoint, optimize, compact), and a restart of the service |

### Configuration

An Administrator sets these on the staff pages. Each is stored in the database, so a backup includes it and a restore brings it back. A reset keeps all of them.

| Setting | Page | Meaning |
| --- | --- | --- |
| Sites | Sites | Each site's code, which the record uses and which never changes; its name; its time zone, which determines when its day begins and ends. The backup schedule runs on the first site's clock. A site can be removed only when no tablet is registered at it; its visits are kept. |
| Organization | Settings | The name shown on the tablet's Welcome screen and on the staff pages. |
| Public address | Settings | The HTTPS origin that staff and tablets use. Sign in with Microsoft is offered only after it is set. |
| Retention period | Settings | The number of days a visitor's details are kept. There is no default: while it is not set, nothing is purged, and every page an Administrator sees shows a notice about it. |
| Look | Appearance | The mode and the theme. |
| Welcome message | Appearance | The line below the logo on Welcome. If it is not set, there is no line. |
| Agreement heading | Agreements | The heading above the NDA text on the Agreement screen. If it is not set, the heading is Our confidentiality agreement. It is not part of an NDA version. |
| Background | Appearance | None, a solid color, or the uploaded picture or video. Uploading a file selects it. |

Five more settings belong to the Administrator but are not stored in the database, because they concern this container and not the record. A restore therefore leaves them unchanged:

| Setting | Page | Meaning |
| --- | --- | --- |
| Web server | Web Server | Every value comes from a fixed list, which the page shows in full, with what the installed Caddy does not support shown and disabled. The defaults: TLS 1.3 only; post-quantum key exchange preferred, with X25519 with ML-KEM-768, X25519, P-256 and P-384; FIPS 140-3 mode off; HTTP/3 off; port 80 redirecting to HTTPS; Caddy's own header and idle timeouts; Zstandard and gzip; every name answered. Preview shows the policy the choices put in force without saving them, and the page shows the policy in force and when the root job last proved it. FIPS mode can be chosen only where the installed Caddy was built with a Go Cryptographic Module version that has a FIPS 140-3 certificate; the page names the module and the certificate, and that the platform is covered by the module's security policy stays the operator's attestation. |
| Certificate | TLS Certificate | The certificate the web server serves, with its private key and certificate chain. Or, from Let's Encrypt: the hostname, a contact address, the key type (ECDSA P-256, or RSA 3,072), the accepted subscriber agreement, and whether automatic renewal is on or paused. |
| Update schedule | Updates | Whether the update run starts automatically, on which days, after which hour, and the maximum random delay: none, 15 or 30 minutes, 1 or 2 hours. The default is every day after 02:00, with a delay of up to 30 minutes. |
| Database tuning | Database | A file next to the database, read when the database is opened. |
| Logo and background | Appearance | Files in `media/` of the data directory. A backup does not include them. |

For the first three, the service writes a request into `system/` of the data directory, and the root job applies it. A request takes effect within seconds, or after an update run in progress has finished, or is rejected with a reason ("Host and process"). The backup settings, the sign-in sources, the Microsoft 365 registration, the email settings and the auditing settings are each stored in a separate file in the data directory, because they contain secrets or name what this container connects to on its network. No snapshot contains them ("Host and process").

Only root writes the following: the web server configuration, the certificate and its key, the update run schedule, and the repository the kiosk follows, with a deploy key if that repository is private. No page touches the repository or its key.

Provisioning can supply `/etc/visitor/visitor.env` for an installation that must be configured before anyone signs in:

- The file contains one `KEY=value` per line. It is read literally and never executed as shell.
- At startup, each of `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS` is applied only to a setting that has never been set. Once a setting has been set, the file's value is never applied to it again, even if an Administrator has cleared it since. A value that cannot be applied is logged and blocks nothing.
- The time zone of the first site in the file becomes the container's time zone. If no certificate is supplied, the host name of the address goes into the certificate the container generates.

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
| Visits purged in one run | 500; the following minutes take the rest |
| Restore upload | 64 MB, on that route only, which also sets its own read deadline |
| Certificate upload | 1 MB, on that route only; 8 files of 256 KB each; 32 certificates |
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
| Sign-in attempts | Within 10 minutes: 5 per name and 20 per source address. The 20 count password sign-ins and the Entra ID sign-ins whose code is redeemed together. An Active Directory user has 5 in total, across both of their sign-in names. The Account page allows 5 checks of the current password or of a verification code per account in 10 minutes |
| Keys a rate limit counts | 1,024 at one time, in each of the limits on check-ins, on enrollment attempts, on sign-in attempts per source address, and on the Account page's checks. While a limit counts that many kiosks, source addresses or accounts with an attempt inside its window, an attempt under a new key is refused like one over the limit. The limit on sign-in attempts per name counts 40,960: every name that the source addresses of one window can try within their own limit, so it is never full |
| A second factor's code | 6 digits, 30 seconds, one step early or late accepted, each code usable once |
| A kiosk's label | 1 to 50 characters |
| Visits | 500 rows on the page; the export has no limit |
| Users | 100 rows on the page; a search finds the others |
| Dashboard | 50 rows per kind; the remainder is shown as a count |
| Names a tablet suggests | 1,000 per site. A group in either directory with more members is not read, and neither are a site's two groups if together they have more; `directory_failed` reports this |
| A directory connection | 16 MiB read from the server; a sync that needs more fails, and `directory_failed` reports it |
| Expected guests | The same limits as a visit for name, company, email, the name of the person visited, and purpose; a date from today to 90 days ahead; the US person question answered Yes or No, or left for the guest to answer |
| Notifications | Sent within an hour of the event, or not at all; 20 seconds for one message, the token included; a server's request to wait is kept for at most 15 minutes, and for 5 when it names no time; the person selected for a guest is stored with the visit for 24 hours; a person Teams rejected is tracked for a week, for at most 200 people |
| Forwarding the log | 1,000 lines are queued while a collector is unreachable; reconnection attempts are at most 30 seconds apart; a connection that the collector closes within five seconds of accepting it counts as a failed attempt; `syslog_failed` after five minutes; three seconds at shutdown to send the queued lines; a datagram of at most 8,192 bytes |
| The visitor log | Within a minute of a change to a visit; in one run, at most 200 changes to visits, and no further visit begun after 20 seconds, the rest in the next minute; 20 seconds for one visit, the token included; a site address of 400 characters and a list name of 255 |
| A message | HTML under 80 KB; an embedded logo of at most 200 KB, PNG or GIF; 20 seconds to send by SMTP; through Microsoft 365, 15 seconds per call and 15 for a token request |
| An SMTP session | 64 KB read from the server, the TLS handshake included; a page shows the first line of the server's response, at most 300 characters |

## Security requirements

The kiosk is an untrusted device in a public lobby. It can add records and close today's visits, and nothing else. Every requirement below is a **must**.

### Network

- The container accepts inbound traffic on TCP 443 and TCP 80 only, plus UDP 443 if an Administrator has turned on HTTP/3. No other process in the container listens on a port. The container runs no SSH server: an operator enters it from the Proxmox host. If an SSH server is ever added, it is reachable only from the Management VLAN.
- The tablet network can reach the container on TCP 443, and can reach whatever the MDM and the OS update services need. It can reach nothing else on the internal network.
- Outbound traffic from the container is limited to the following destinations:
  - the package repositories;
  - GitHub, over HTTPS for a read-only fetch, or over SSH with a deploy key if the installation updates from a private copy of the repository;
  - the sign-in and Microsoft Graph endpoints of the cloud that the app registration belongs to, once the registration with Microsoft 365 is set up;
  - the domain controllers, once Active Directory is a sign-in source, on TCP 636, or on TCP 389 if plain LDAP was chosen;
  - the SMTP server, once email is sent through one (one host, on the configured port);
  - the syslog collector, once the log is forwarded to one (one host, on the configured port, over TCP or as UDP datagrams);
  - the backup destination, once one is configured (one host, on TCP 22 or 445);
  - once certificates from Let's Encrypt are turned on: Let's Encrypt's ACME endpoints over HTTPS, for DNS-01 the DNS provider chosen (for RFC 2136, the validation zone's name server on TCP and UDP 53; for another provider, its API over HTTPS), and the resolvers root configured, for the preflight's queries. For HTTP-01, the CA connects to port 80, which Caddy already serves.

### Kiosk trust

- An Administrator enrolls a tablet by generating a one-time code, which is entered once on the device. A tablet can be revoked with immediate effect.
- Enrollment sets a random 260-bit token in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`. The server stores only the hash of the token. Chrome keeps no cookie longer than 400 days, so the server sets the cookie again on every `GET /` from an enrolled kiosk.
- **A tablet's browser stores its enrollment twice: in the cookie and in a key,** because a browser can lose a cookie and nothing else. The key is an Ed25519 key pair. The page on a device that is not enrolled generates it with the Web Crypto API and stores it in IndexedDB. The private key is not exportable, so no script can read it, including the page's own script. The public key is sent to the server with the enrollment code and is stored on the kiosk's row in the transaction that redeems the code, so a tablet is never enrolled without the key it sent.
- **A signature restores the cookie.** The page on a device that is not enrolled includes a challenge: an expiry time one minute ahead, and an HMAC of that time that only the running service can compute. A browser that holds a key signs the challenge and sends the public key, the signature and the challenge to `POST /enroll/key`.
  - If the key belongs to an enrolled kiosk, the response sets a new token in the cookie, which invalidates the kiosk's previous token, and the kiosk page opens; the log line identifies the kiosk.
  - If the key belongs to no kiosk, the response is 404 and the browser replaces the key with a new one.
  - If the key belongs to a kiosk whose site is not configured, which a restore of a snapshot from before the site was added can leave, the response is 409 and sets no cookie; the log line identifies the kiosk and says that its site is missing, as it does for a request with that kiosk's cookie.
  - After a 409 or any other failure the browser keeps its key and the page retries every minute, unless someone is typing a code.
  - As a result, a tablet asks for a code again only if its browser lost the cookie and the key together (clearing the browser's site data for the site does this), or if the tablet was revoked.
- **Revoking a kiosk invalidates its key together with its token,** and a reset invalidates every key. A restore keeps the keys of the tablets that the restore keeps. Clearing a tablet's cookies does not remove its access; Revoke does.
- Kiosk routes are write-only, with three exceptions that a lobby needs: the check-out list, today's expected guests, and the suggested names. No kiosk route returns a closed visit, a visit of another day or another site, or any visit field beyond the four fields of the check-out list. For an expected guest, a kiosk route returns the four fields that the guest's host entered and whether the host answered the US person question, never the answer itself. For staff, it returns only a display name.

### Staff access

- **There are two roles.** An Administrator has access to everything, at every site. A Host has access to the visits, the export and the expected guests of the sites assigned to them, can close an open visit at those sites, and has access to nothing else. Every route declares the role it requires.
- **There are three sign-in sources.** Entra ID, Active Directory, and local accounts. An Administrator turns the first two on and off on one page. Local accounts are always available, so a wrong setting can never lock everyone out.
- **The role comes from the source, at every sign-in and every sync.** For Entra ID and for Active Directory, the role is membership of one of two groups, including nested membership. For a local account, an Administrator sets the role. A person who is in both groups is an Administrator, and a person who is in neither is refused. A session has the role that its own sign-in was given, until it ends. A person whose two directories give different roles therefore has, in each session, the role of the directory that session signed in through, and the Users page shows the role that a directory stated last, at a sign-in or in a sync. A sync states the role of everyone it lists, also of a person who has signed in, and changes no open session. The session of a local account follows the account: a role that an Administrator changes applies at once.
- **An Administrator assigns a Host's sites in the app,** one person at a time. A Host with no site sees no visits. A person can be assigned as soon as the app knows about them: a local account when it is created, a member of a sign-in group of either directory after the directory sync, and anyone else after their first sign-in.
- **The Staff Sign-in page** accepts a name, a password and the second-factor code, and shows Sign in with Microsoft when Entra ID is on. The server looks up a name among the local accounts first and in Active Directory second. As a result, a directory outage never blocks a local account, and a local account's password is never sent to the directory.

One account for each person:

- **A person has one account, whichever source they sign in through.** Each directory has its own permanent identifier for a person: the entry's `objectGUID` in Active Directory, and the account's object ID in Entra ID. An account stores at most one identifier from each directory, and a sign-in or a directory sync finds the account by that identifier.
- **An identifier that the database does not know yet** is attached by the first of these rules that applies:
  1. To the account that has the same Active Directory account, matched by security identifier. Active Directory stores the security identifier as `objectSid`, and Entra ID repeats it in the token's `onprem_sid` claim for an account that was synchronized from Active Directory.
  2. To the one person with the same user principal name.
  3. To the one person whose user principal name or email address in the other directory is this account's email address, or whose email address there is this account's user principal name.
  4. Otherwise a new account is created.
- An identifier that a sync removed, because its directory no longer listed the person, is matched in the same way when the directory lists the person again.
- A directory's list states the user principal name and the address of each of its accounts, so a value that the list no longer has no longer links the account, while a sign-in that provides a value not at all leaves the stored one.
- **A user principal name or an address links two accounts only if it is one account's on each side.** A value that two accounts of the other directory have links neither of them, and so does a user principal name that a second account of the same directory has, or an address that a second account of the same directory has as its address or as its user principal name.
- **Never linked.** Two accounts are never linked by a display name. Two identifiers from the same directory are two people. Two different security identifiers are two people, even if everything else matches. A local account is never linked to any other account.
- **A merge.** When a sign-in or a sync shows that two accounts are the same person, the two are merged. The account that has signed in is kept, or the older account if both or neither have. It has the sites of both accounts, and it keeps its own second factor and email address or, if it has none, takes the one the other account had. If either account was disabled, the merged account stays disabled. The other account's sessions end.
- **The security identifiers correct a link that a name made.** As soon as the directories have provided one for each of an account's two identifiers and the two differ, the Entra ID identifier is removed from the account and matched again as an unknown one. Only the first security identifier that a directory provides for an identifier is compared: one that changes later unlinks nothing.
- **Nothing else separates two linked accounts.** No page does: a link that a name made between the accounts of two people, and that no security identifier contradicts, stays.
- **After the correction** the account keeps the Active Directory identifier, the sites and the second factor, the Entra ID identifier gets an account of its own with no sites, and the sessions that signed in through Entra ID end. The account that keeps the Active Directory identifier shows the role that a directory stated last, through either directory, until Active Directory states it again at its next sync or sign-in.

Entra ID:

- Entra ID is reached through the installation's single app registration with Microsoft 365. It is off while that registration is not set up, regardless of the settings on the Authentication page.
- Sign-in uses the OIDC authorization code flow with PKCE against the registration's tenant, and validates state, issuer, audience, nonce and signature. The code is redeemed with the registration's certificate. The sign-in requests the scopes `openid profile`: the identity of the person, and none of their data.
- A person is identified by the account's object ID, the token's `oid` claim, which is the same in every token and in every group membership list. A token without it is refused. An account that is stored under the token's subject claim is found by that claim at the person's next sign-in, and is stored under the object ID from then on.
- The two groups are identified by their object IDs. After the token is validated, one call to Microsoft Graph returns which of the two groups the person is a member of, at any depth of nesting. Conditional Access enforces multi-factor authentication, not the app.
- A person's name is the token's `name` claim. The sign-in name is used only if a token has no `name` claim.
- A person's user principal name is the token's `upn` claim if the registration adds it, and the `preferred_username` claim otherwise. `onprem_sid` is an optional claim. If a registration adds it to its ID tokens, the app links a person exactly to their Active Directory account, even where the two directories use different names for that person.
- The directory sync that lists the people of Active Directory also lists the people of Entra ID: the members of the two groups and of each site's suggestion group, including nested groups, by display name, with each person's user principal name and email address, in pages of 999. The sync does not read whether an account is disabled.
- A group that the tenant does not have, for whose object ID Microsoft Graph answers 404, is skipped as a missing Active Directory group is: nothing that it lists changes, every other group is still read, `directory_failed` is raised, and the response names the group. A missing permission (403) concerns every group, so it ends the sync of Entra ID for that run.

Active Directory:

- The default is LDAPS on TCP 636: TLS 1.2 or newer, with the server's certificate checked against the CA certificate that an Administrator pasted. That check cannot be turned off. There is no StartTLS. Each page that holds a pasted CA certificate (Authentication, Notifications and Auditing) lists the certificates with their expiry dates, and names the certificate that has expired in place of the list once one has. A save checks a pasted CA certificate only when the saved settings connect with it; otherwise it is stored as entered.
- An Administrator can choose plain LDAP on TCP 389 for a directory that offers nothing else. Names and passwords then cross the network unencrypted, and the page shows a warning for as long as that choice is in effect.
- The directory can have a secondary server next to the first, with the same port, connection type and CA certificate. A sign-in or a sync uses whichever server responds, and the server that responded last is tried first. A sync also tests each server separately: if one server does not respond while the other does, the page that started the sync shows this, and the `directory_failed` alert is raised until a sync reaches both servers.
- Every call to the directory has a five second timeout.
- People are searched for under one search base and nowhere else, both at sign-in and during a sync, wherever the groups themselves are located. A search base that is a single organizational unit excludes the accounts of the neighbouring unit.
- The app binds as a read-only account and finds exactly one enabled user whose `sAMAccountName` or `userPrincipalName` equals the typed name, escaped for the filter. It then binds as that user with the typed password. An empty password is refused before any bind, because a directory treats a bind with an empty password as an anonymous bind and returns success.
- The two groups are identified by their distinguished names, and membership is queried with the matching rule that follows nested groups (**verify**: `1.2.840.113556.1.4.1941` against Active Directory itself; the lab's stand-in directory implements the rule in its own code).

The directory sync:

- The read-only account runs a directory sync once a day, whenever the Authentication page is saved, and when an Administrator presses Sync directories on the Users page or the Authentication page.
- One sync runs at a time. A sync requested while another is in progress reads nothing and is refused with a notice, and a save is still stored. The daily sync counts a sync in progress as its own.
- The sync reads the enabled members of the two groups and of each site's suggestion group, including nested groups, by `displayName`, with each person's `userPrincipalName`, `mail` and `objectSid`; a sign-in reads the same attributes.
- After a sync, the people of the two groups appear on the Users page, each with the role that their group grants and, under the name, the `sAMAccountName` they sign in with. The response to a save shows how many people each role has. A person who has signed in is given the listed role as well, and an open session keeps the role of its own sign-in. A person who never signed in and is no longer listed is removed, unless an Administrator disabled the account.
- A sync that fails keeps the lists unchanged and raises `directory_failed`, whose banner names the directory. A sync that was canceled, as by a browser that left the page before the answer, neither raises nor clears the alert: it stays as the last complete sync set it. A failure of one directory does not stop the sync of the other, just as it does not stop a sign-in.
- A site keeps its current people while either of its groups could not be read, and gets the people of both groups once both are read. A person whom both directories list with the same user principal name appears once among the site's people, with the details from each directory. A site without a group, and every site while both directories are off, has only its assigned Hosts.
- **A group that does not exist is skipped.** A sync reads each group's own entry first, by its distinguished name, and skips a group that has none, as a group that was deleted, renamed or moved has: nothing that the group lists changes, every other group is still read, `directory_failed` is raised, and the response names the group as the page labels its field. While either of the two sign-in groups is skipped, no account of the directory is added, changed or removed. While a site's suggestion group is skipped, the site keeps its current people. A group with more than 1,000 members is skipped in the same way.
- **A person's address.** The email address of a directory user comes from the directory. A sync sets it, and removes it once no directory lists an address for the person. A sign-in that returns no address keeps the existing one, and no page can change it. The email address of a local account is what an Administrator enters on the Users page. An address appears only on the staff pages: a tablet receives the names of a site's people and nothing else about them.

Local accounts:

- A password is stored as its PBKDF2-HMAC-SHA256 hash, with 600,000 iterations and a salt of 16 random bytes, using `crypto/pbkdf2`. A wrong name costs the same work as a wrong password and gets the same response. With Active Directory on, a name that matches no local account is sent to the directory after that work, so such a sign-in takes longer than a local one.
- **The first account.** At startup, a database with no users gets one user: the local Administrator `admin` with the password `password`. After its first sign-in, this account can open only one page until it sets a password of its own. While any Administrator account has an assigned password that its user did not choose, `/healthz` includes `default_password` and every Administrator page shows a warning.
- The last enabled local Administrator cannot be disabled, demoted or removed.
- An Administrator cannot change their own role or disable their own account. Another Administrator can do both.
- **The recovery path.** An operator with root access in the container creates the empty file `/var/lib/visitor/reset-admin` and restarts the service. At startup, the service restores `admin` as a first account (enabled, with the default password and no second factor), deletes the file, and writes a log entry about it.

The second factor:

- A time-based one-time password (RFC 6238, SHA-1, six digits, thirty seconds), implemented with the standard library. Each code is accepted only once.
- The account page offers it to every session that signed in with a password, whether the password was verified locally or by Active Directory. No one is required to set it up unless an Administrator turns on the setting that requires it. With that setting on, such a session of an account without a second factor is restricted to its account page until the account has one. For Entra ID, the second factor is Entra ID's own: a session that signed in through Microsoft typed no password here, so it is neither offered nor required a second factor, also for a person who exists in both directories.
- Enrollment shows the key as a QR code and as text. The second factor is turned on once a code from that key is entered together with the account's password: for a local account, its own password; for an Active Directory account, the name and password it signs in with. Turning it off requires a code. An Administrator can clear the second factor of any account, including their own, for a lost phone.

Sessions and the log:

- Sessions are stored server-side, by the hash of the session id, expire after 30 minutes idle and 8 hours absolute, and are carried in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`.
- A request that a page's script makes on its own, to refresh the page's content, is served but does not count as session activity, so a page left open signs out after 30 minutes like any idle session. The browser marks which request is which in `Sec-Fetch-Dest`, a header that no script can set.
- A session identifies a user and the source the user signed in through, and for a directory's person it stores the role that this sign-in was given. Every request reads the user's sites and disabled flag again, and the role of a local account, so a change by an Administrator applies from the next request. A session through a directory is valid only while the user has an account in that directory, so it ends when the security identifiers separate that account from the user's. A change in the source applies to a session at the next sign-in, at most eight hours later, and to the role that the Users page shows at the next sync.
- Every staff action and every sign-in, including refused sign-ins, is logged with the user's identity. A refused sign-in for an existing account names the account. A typed name that matches no account is not logged. A form that the service's own validation rejects is logged with the reason that its page shows, and so is a form that is refused for another reason (not found, already under way, too large); a notice that quotes a mail server or Microsoft is shown and not logged.
- A download (the export or a snapshot) starts from the staff pages: a request that the browser marks as cross-site (`Sec-Fetch-Site`) is refused with 403.
- A name that a sign-in source provides for a person is validated with the rules for a typed line of text and the maximum name length before it is stored or suggested.
- The settings of the sign-in sources are files in `auth/` in the data directory ("Host and process"). Settings that are not intact at startup stop nothing: both directories are off, local accounts sign in, and the Authentication page says that the saved settings were rejected, with the reason where a setting failed its check, until the page is saved.
- The users are stored in the database, so a snapshot carries their password hashes and second-factor keys wherever the snapshot goes.

### Microsoft 365

- **One app registration.** All calls from this installation to Microsoft 365 use one single-tenant app registration in Entra ID. An Administrator enters it on one page: the cloud, the tenant ID and the application ID. No licensed user is required. A registration that is stored but not intact at startup is not used: every feature that needs it reports the registration as not configured, and the Microsoft 365 page says why it did not load until the page is saved. `docs/MICROSOFT365.md` describes the setup steps in the tenant.
- **Three clouds.** Commercial and GCC tenants sign in at `login.microsoftonline.com` and use Microsoft Graph at `graph.microsoft.com`. GCC High uses `login.microsoftonline.us` and `graph.microsoft.us`. Teams is at `teams.microsoft.com`, and for GCC High at `gov.teams.microsoft.us`. For any other cloud, an Administrator enters its addresses, each an HTTPS address: the sign-in endpoint, the Microsoft Graph endpoint and, if people are to be notified in Teams, the Teams endpoint.
- **No client secret (must).** The registration authenticates with a certificate. The service generates the private key (RSA, 3,072 bits) and a self-signed certificate valid for two years, and offers the certificate for download so that it can be uploaded to the registration. The key is a file in `m365/` in the data directory ("Host and process") and never leaves that directory: no page, download, snapshot or log line contains it. Each authentication uses a client assertion signed with the key (PS256, with the certificate identified by its SHA-256 thumbprint). The assertion is addressed to the single token endpoint, is valid for five minutes and can be used only once.
- **Certificate renewal without a gap.** The next certificate is created beside the active one and stays pending. On every token request the pending certificate is tried first. It becomes the active certificate when Microsoft issues the first token for it; until then the active certificate is used. An Administrator can discard a pending certificate. `m365_certificate_expiring` is raised 30 days before the active certificate expires.
- **Least privilege (must).** Sign-in requests only `openid profile`, and the registration needs only the application permissions of the features that are on.
  - Entra ID needs `GroupMember.Read.All` and `User.ReadBasic.All`. The visitor log in SharePoint needs `Sites.Selected`, which grants access to no site by itself, plus a write grant on the one site that holds the list ("Auditing"). Email through Microsoft 365 requires no Microsoft Graph permission at all ("Email").
  - The page lists each permission with what uses it, what it allows and its status for the registration: granted, missing, or not needed while its feature is off. A permission that the registration holds but that nothing in this installation uses is listed as excess, to be removed.
  - The granted permissions are read from the access token that Microsoft issues, at each connection test and each token request, so reading them requires no permission of its own.
  - Where the registration holds the Graph permission `Mail.Send`, which allows sending as any mailbox in the tenant, the page names that access explicitly. The same applies to the Graph permission `TeamsActivity.Send`, which reaches everyone in the tenant, and to the permissions that reach every SharePoint site in the tenant.
- **The Teams app.** A person is notified in Teams through an app of the registration that is installed for that person. The page offers the app for download, as a package to upload to the tenant's Teams. The package is identical every time it is generated for the same registration:
  - A manifest that names the registration, also in the app's own ID, and requests one permission from each user the app is installed for: `TeamsActivity.Send.User`, to post a notification to that user's activity feed.
  - The notification types that are sent, each with the text Teams displays for it: a guest is scheduled, a guest has arrived, a test.
  - Two icons. No tab, no bot and no domain: the app opens nothing and reads nothing.
  - Installing the app for a person is what grants the permission. Entra ID grants nothing for it and no token contains it, so the page's list of permissions does not show it.
- **A notification** is sent with `POST /users/{person}/teamwork/sendActivityNotification` to a person identified by object ID or user principal name. It contains one of the declared types, the values for its text, a text topic and a preview line. A text topic requires a link into Teams, and the link opens the app in the cloud's own Teams. Teams returns 403 for a person the app is not installed for and 404 for a person it does not know.
- **Calls.** Every call to Microsoft, including sign-in calls, has a timeout of 15 seconds, follows no redirects and reads at most 4 MiB of the response. A token request has 15 seconds in all, whichever certificates it tries, and a caller waits for another caller's token request no longer than its own deadline allows. One client makes all calls. The next page of a list is requested only from the cloud's own Graph address. A token is cached in memory until five minutes before it expires, and discarded when the registration changes or Microsoft rejects it.
- **An invalid registration stops nothing.** It is saved regardless of Microsoft's response, and the page shows that response. A registration that cannot be read at startup is treated as absent: Entra ID is off, and local accounts and Active Directory can still sign in.

### Email

- **One message, two delivery methods.** A message is composed once, as MIME, and is sent by the method an Administrator chose on the Notifications page: none, Microsoft 365, or an SMTP server. Both methods receive the same bytes. Every message is sent from one address, in the organization's name.
- **A letter and a layout.** Each part of the service that sends email provides a letter: a subject, a preview line, a heading, paragraphs, details as label and value pairs, and a note. One layout, `web/templates/mail.html` and its plain-text counterpart `mail.txt`, turns every letter into a message.
- **The message.** A plain-text part and an HTML part as alternatives, plain text first, each in UTF-8 with quoted-printable encoding, so every line is ASCII, at most 76 characters long and ends in CR LF. The headers are From, To, Subject, Date, Message-ID, MIME-Version, and the two headers of an automated message, `Auto-Submitted: auto-generated` and `X-Auto-Response-Suppress: All`, so that out-of-office replies are not sent to a kiosk. Each header stays on one line whatever the letter's text contains: control characters become spaces, non-ASCII text is encoded as RFC 2047 specifies, and a long header is folded.
- **An address is ASCII only.** An address is written into a header as it is, so the From address, the alerts address and a site's front desk address are ASCII only: the Notifications page and the Sites page reject any other, and an internationalized domain is entered in its `xn--` form. A recipient whose address is not ASCII is that one message's own rejection, and no server is asked.
- **Rendered by every mail client (must).** A test over every letter holds the HTML to what the least capable mail client still renders:
  - One column at most 600 pixels wide, laid out with tables marked `role="presentation"`.
  - Every style is inline, on its own element. No stylesheet, script, web font, SVG, form, background image or `data:` image, and nothing loaded from any server.
  - Each background color as a `bgcolor` attribute next to its style, and an explicit font on every cell and paragraph, from a stack of system fonts.
  - No pure white and no pure black.
  - A hidden preview line, a title, the language, and explicit dimensions for every image.
  - For classic Outlook, a fixed-width table around the layout and the pixel scale, in comments that only Outlook reads.
  - No links.
- **The organization's branding.** A message starts with a band in the accent color of the light palette and is headed by the organization's name. If the logo of the light pages is a PNG or a GIF of at most 200 KB, it is embedded in the message as a part beside the HTML, which refers to it by its `cid:`. It is shown within 240 by 48 pixels, with the organization's name as its alternative text. Any other logo is replaced by the name in text. No image is ever loaded from the kiosk.
- **Through Microsoft 365.** The message is sent with `POST /users/{mailbox}/sendMail` in Graph's MIME format, with the registration's token, as the mailbox that the From address names. That mailbox is a shared mailbox, which needs no license. The permission to send is the Exchange Online role `Application Mail.Send`, assigned to the registration for that one mailbox (`docs/MICROSOFT365.md`). No token contains it, so only the test message shows whether it is in place.
- **Through an SMTP server.** One of three connection types: STARTTLS on port 587, the default; TLS from the first byte on port 465; or no encryption on port 25, for a relay that supports nothing else, with a warning on the page for as long as that setting is in use.
  - TLS 1.2 or later is required, and the server's certificate must be valid for its name. If a CA certificate is pasted, it is the only one trusted; otherwise the system's CAs are trusted.
  - With STARTTLS, nothing is sent to a server that does not offer it.
  - An account is optional, authenticates with PLAIN, and is never used without encryption: the page rejects that combination.
  - A message has 20 seconds to be sent, or less where its caller's deadline is sooner, which the connection, the TLS handshake and every command keep. A session reads at most 64 KB from the server, the TLS handshake included. A server that sends more is disconnected, which is a failure of the delivery method.
- **Failure handling.** A send has one of three outcomes: the server accepts the message, email is off, or a failure that states which of two kinds it is. A rejection of one message, or of its recipient, affects only that message, and the next one is tried. Any other failure is a failure of the delivery method, and no message is sent until the cause is fixed: the server is unreachable or does not answer in time, its certificate is not accepted, the account or the sender is rejected, the registration may not send as the mailbox, or a relay refuses to relay for this installation (a 5.7 status). A temporary (4xx) reply, a greeting other than 220 included, is a failure of the delivery method that also asks to wait ("Notifications").
- **The test message** is sent from the page to an address that the Administrator types, by the saved delivery method, and the page shows the result, including the first line of the SMTP server's response where it returned one, at most 300 characters. Saving the page sends nothing.
- **Settings.** `mail/settings.json` and `mail/smtp-password` in the data directory ("Host and process"). The settings file also stores whether Teams notifications are on, so the page that sets both saves them together. The password is deleted when the account is cleared. If the settings are not intact at startup, email is off and nothing else stops.
- **Never logged:** a recipient's address. A rejection of one message is logged with the server's status code only, because its text may contain the address.

### Notifications

The service notifies people of three events through two channels: email and a Teams notification. Each channel is turned on or off separately on the Notifications page, and a person is notified through every channel that is on and can reach them.

| Message | When | To | By |
| --- | --- | --- | --- |
| A guest is scheduled for you | A Host enters an expected guest | The person visited, unless that person entered the guest | Email and Teams |
| Your guest has arrived | A check-in is committed | The person visited, otherwise the site's front desk | Email and Teams; the front desk by email only |
| An alert was raised or cleared | The list of alerts differs from the list last sent | The alerts address on the Notifications page | Email only |

- **The person visited has no role.** They do not sign in and have no account: they are one of a site's people, with the email address and names that a directory sync provided. Administrator and Host remain the only two roles.
- **The two channels.** Email is on while the Notifications page has a delivery method set ("Email"). Teams is on while it is selected there and the registration has its certificate and its cloud's Teams address ("Microsoft 365"). Email reaches a person who has an email address. Teams reaches a person whom a directory sync identified by an Entra ID object ID or by a user principal name, and for whom the Teams app is installed.
- **Who is notified of an arrival,** decided per channel, by the first rule that applies:
  1. The person a Host selected for the entry, if the guest names that person at the tablet and the channel reaches them.
  2. The one person among the site's people whose name exactly matches the name the guest gave, if there is exactly one such person and the channel reaches them.
  3. By email, the site's front desk (an address on the Sites page), in a message that says whom the guest asked for.
  4. Nobody.
- **Message content.** The guest's name and company, the site, the date or the time in the site's time zone, and who registered the guest. Never the guest's email address, the answer to the US person question or the purpose of the visit. A Teams notification shows this in two lines under the site's name: first the guest and the date, or that the guest has arrived, and then a preview line with the rest. An alert message lists what was raised, what was cleared and what is still active, each in the text of its banner.
- **The record is the queue (must).** Nothing is queued anywhere. Each channel reads check-ins from the record in order, starting from its own position, which the service stores in the settings. An expected guest's entry records, for each channel, whether its message is still owed. The alerts are compared with the list last sent. A check-in, a saved entry and a save of the Notifications page each trigger a delivery, which no request waits for, and the scheduler retries every minute. One delivery runs at a time, and within it the two channels run in parallel: neither waits for the other.
- **Within the hour or not at all.** A message is sent within an hour of the event it reports. An arrival or an entry that has waited longer is skipped.
- **A failing channel blocks only its own queue.** A rejection of one message affects only that message, and the next is tried. While the channel itself fails, no later message is sent through it, its alert stays raised (`mail_failed`, `teams_failed`), and it is retried every minute. The other channel continues meanwhile.
  - One message has 20 seconds, with the token it needs and every call or SMTP command in it, so a server that accepts the connection and never answers holds its channel no longer than that. The visitor log has the same deadline for one visit ("Auditing").
  - A server that asks to be called again later is not called through that channel before then, also when a check-in wakes the follower: Microsoft's Retry-After on a 429 or a 5xx answer, in seconds or as a date, and five minutes for a 429 without one and for a mail server's temporary (4xx) reply, which names no time. A wait is kept for at most 15 minutes, in memory only, and a save of the Notifications page ends it. The visitor log waits in the same way, and a save that changes it ends its wait.
  - A failure of email raises its alert at once. A failure of Teams raises its alert at once when Microsoft rejects the request, and otherwise, as for one timeout or one throttling answer, only when the next per-minute run that calls Teams fails too. A run that a check-in or a saved page starts does not count, and neither does a run that waits.
  - The first message sent through the channel clears the alert.
  - A raised alert is stored with the channel's position, so a restart of the service neither clears it nor reports it a second time. A message that the service's shutdown interrupts is no failure: it is sent after the restart. A message the server accepted before the shutdown is recorded as sent, and is not sent again.
- **A person Teams rejects.** When Teams rejects a notification because the app is not installed for the person or Teams does not know the person, that affects only that person: it raises no alert and blocks nothing, and email still reaches them where email is on. The service records who was rejected and when, for one week and for at most 200 people, and the Notifications page shows how many people that is. A notification that reaches a person removes them from that list. For such a rejection the log records Microsoft's status and error code, never its message text.
- **While a channel is off, nothing is owed through it, then or later.** The service keeps no state for it, and an entry made meanwhile is counted as notified through that channel. When the channel is turned on, it starts at the end of the record, and email starts with the alerts as they are at that moment. A restore and a reset start both channels the same way: nobody is notified of what they brought in. Email that is off because its stored settings did not load at startup is not off by an Administrator's choice: `mail_failed` is raised from startup until the Notifications page is saved, and the page states why the settings did not load.
- **The alerts.** While email is on, the alert list is compared after the scheduler's other per-minute jobs, and a change to the list produces one message. The first comparison, and every comparison while no alerts address is set, stores the list and notifies nobody. `mail_failed` is never mailed: it means that no mail can be sent. No alert is mailed in a delivery in which an email could not be sent. In any other delivery a changed list is mailed, also while `mail_failed` is still raised from an earlier one, and a message that the server accepts clears it. `teams_failed` is mailed like any other alert.
- **The test notification** is sent to the Teams account of the Administrator who requests it: to their Entra ID object ID, or otherwise to a sign-in name of theirs that is a user principal name. A local account has neither, and the response says so. The response shows how Teams handled it, which tests the app: whether it is uploaded, installed for this person, and allowed.
- **The log** records each message that was sent or rejected, with its type, its channel, its visit or entry, and its site. It records once that a channel fails, when the channel's alert is raised, in the same form. It never records the recipient.

### Auditing

This installation records what happened in two places that it cannot rewrite afterwards, each configured on the Auditing page: the service's log at a syslog collector, and the visits in a SharePoint list.

The service's log is this installation's record of its own activity: every staff request and who made it, every sign-in and every rejected sign-in, what the scheduler did, and once a day the chain head of the record. It never contains a visitor's name.

- **Every line is forwarded (must),** at the moment it is written to the file and with the same text. There is no filtering. The one line that only the collector receives is the forwarder's own count of lines it could not forward.
- **The format.** Each line is an RFC 5424 message: facility local0; the severity of the line's level (error 3, warning 4, debug 7, anything else 6); the time the line was written; as host name, the host of the installation's public address; the application name in lower case; the process ID; no message ID; no structured data; and then the log line itself, which is JSON.
- **Three transports.** TLS (RFC 5425, port 6514): the collector's certificate must be valid for the name entered, issued by the pasted CA and no other, or otherwise by a CA the system trusts; TLS 1.2 is the minimum. TCP or UDP datagrams (port 514), for a collector that supports nothing else: for as long as that setting is in use, the page warns that every line crosses the network in clear text. Over a connection, each message is prefixed with its length in octets. A datagram is the message alone, truncated at 8,192 bytes.
- **Forwarding never slows a request (must).** Writing a line puts it in a queue and returns. One sender drains the queue in order.
  - While the collector is unreachable, the latest 1,000 lines wait: each further line drops the oldest, and drops are counted. The collector is retried after one second and then at intervals of at most 30 seconds, and once it is reachable again it first receives the number of lines it missed.
  - A connection that the collector closes within five seconds of accepting it counts as a failed attempt: a collector that accepts every connection and then closes it is treated as unreachable, and is retried no more often than one that accepts none.
  - A line leaves the queue once it has been written to the connection, so a line may arrive twice, and no queued line is dropped without being counted. Syslog has no acknowledgements: a line written to a connection at the moment the collector closes it can be lost without being counted.
- **The file remains the complete log.** Forwarding removes nothing from it, and it contains whatever the collector missed.
- **`syslog_failed`** is raised once the collector has been unreachable for five minutes, and cleared when a connection to it has lasted five seconds: a connection that the collector has only just accepted does not end the outage. An outage that has raised the alert is stored, so a restart of the service neither clears the alert nor starts the five minutes again. The log records once that the collector fails and once that it accepts lines again, and records no recovery when forwarding is turned off or given another collector. The page shows since when the collector has been unreachable and why, how many lines are waiting, and how many have not been forwarded since the service started.
- **Startup and shutdown.** The log lines of startup wait until the settings are read, so the first line a collector receives from a run is that run's first line. At shutdown, the lines still waiting have three seconds to be sent.

The visitor log is the visits in the form an assessment requires, kept under the tenant's own rules and readable by whoever the tenant grants access to the list:

- **Every visit has an item (must)** from the moment the visitor log is turned on. The item is created within a minute of the check-in, with the columns of the export. The item's title is the visit ID, and its other columns are the site, the check-in time, the guest's name, company and email address, the person visited, the purpose, the answer to the US person question, the agreement version, the state, the end time, the tablet, and whether the details were purged here. A single-line column holds 255 UTF-16 code units, so a longer purpose, which is possible only with characters outside the Basic Multilingual Plane, is truncated in the list.
- **The item follows the visit.** A check-out, an undone check-out, a close by staff and the midnight close update its state and end time within a minute.
- **SharePoint keeps the items (must).** The service never deletes or empties an item. When a visit's details are purged here, its item is marked as purged and keeps its text: how long the list keeps a guest is for the tenant to decide, with its own retention.
- **The record is the queue.** The list follows the record's changes to visits from its own position, stored as `audit_sharepoint` in the settings. A visit is written as it is at that moment: its item is looked up by visit ID and then created or updated, so writing a visit twice changes nothing. One run follows at most 200 changes to visits, and begins no further visit once it has run for 20 seconds. The rest waits for the next minute. Writing one visit has 20 seconds, and while SharePoint has asked to be called again later, a run writes nothing, as a notification channel waits ("Notifications").
- **Nothing from before.** When turned on, the list starts at that moment, and while it is off nothing is owed, then or later. A visit that began before and ends after gets its item when it ends, while its details are still here. A restore and a reset start the list at the end of the record they brought in.
- **A visit that SharePoint does not accept blocks the queue,** together with every visit behind it in record order: it is retried every minute. `sharepoint_failed` is raised at once when Microsoft rejects the visit, and otherwise, as for one timeout or one throttling answer, only when the next run that writes fails too. It stays raised until SharePoint accepts the visit, and it is stored with the list's position, so a restart of the service neither clears it nor reports it a second time. The log records once that the list fails, when the alert is raised, and once that it works again, with the visit ID and its site and never a name. For a rejection it says that SharePoint rejected the visit, with Microsoft's status and error code and not the text that accompanies them, and for any other failure that the visit could not be written.
- **The tenant creates the list.** The registration may write to the one site and creates nothing there: `docs/MICROSOFT365.md` has the commands that create the list with its columns and give the grant. A save that turns the visitor log on, or names a different list, first looks up the list by the site's address as a browser shows it and by the list's name. A missing list, a site the registration has no grant on, and a list that lacks a column are each reported by name, and nothing is saved. The page looks up the list again on request, and finds it again if it was recreated under the same name.

**Settings.** `audit/settings.json` in the data directory holds the settings for both ("Host and process"). If the settings are not intact at startup, nothing is forwarded or written, and nothing else stops. The alert of each destination that the file had turned on (`syslog_failed`, `sharepoint_failed`, and both for a file that cannot be read) is raised from startup until the Auditing page is saved, and the page states why the settings did not load.

### Web hardening

- Headers: `Strict-Transport-Security`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a `Permissions-Policy` that denies camera, microphone and geolocation.
- An uploaded file is stored as the type its content shows, never as the type its name or the browser claims: a logo is a PNG or a GIF with a valid header, or a well-formed SVG that declares no entities; a background is a PNG, a JPEG, a GIF, an MP4 or a WebM.
- A page shows a logo only as an image, where nothing in an SVG runs, and the file's own route responds with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`, so that an SVG opened directly is equally inert.
- Cross-site request protection on every state-changing route uses `http.CrossOriginProtection`, with no bypass patterns.
- All input is validated server-side for type, length and character set. A staff form is read whole before its handler runs: a form that is incomplete or over the size limit is refused with 413 and saves nothing, and a multipart form is accepted only on the four routes that take a file and refused with 415 on every other. All output goes through `html/template` contextual escaping. All SQL is parameterized.
- In the CSV export, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so that nothing typed in the lobby runs as a formula on a staff computer.

### Host and process

- The container is unprivileged, with nesting off and no bind mounts from the host.
- The service user owns only `/var/lib/visitor/`. The binary and config are root-owned and not writable by the service.
- **The service only makes requests.** The service changes nothing in the container. The settings an Administrator makes for the web server, its certificate and the update schedule are written by the service into `system/` in its data directory, as choices from fixed lists and, for a certificate, one file that contains the certificate, its chain and its key. The request records its format version once that version is newer than the first. A release that finds a request in a format newer than its own (an installation rolled back to an older release) does not read it: the pages change nothing in it, the root job changes nothing and starts no update run, and both explain why.
- **Root decides.** The root job is `visitor system`, started every minute from root's crontab; it is the only code in the binary that runs as root. A command takes no further word, so that a mistyped line is not run as the command it starts with: `visitor system` or `visitor version` followed by another word prints the usage text, and the one exception is the root job's own `system watch`. The process that cron starts hands that minute to a separate process, `visitor system watch`, and exits. That process runs once, and again as soon as the request or an uploaded certificate changes, so a change requested on a page is under way within seconds. An uploaded certificate's file names the request that announces it. The root job takes the certificate only together with a request it has not answered, and never while the request that the file names is still to come, so its response to the announcing request says what became of the certificate; an upload whose request was never written stays in the service's folder until the next request. Only one such process watches at a time. Anything it cannot do is reported in its response, which the page shows: a rejected request, and an update run that could not be started.
  - It reads `system/` through `os.Root` scoped to the data directory, accepts the request only if every field is known and every choice is in its list, and parses and checks a certificate and its key itself.
  - The web server's configuration is text that the run generates from the checked values. Nothing an Administrator typed reaches it except a host name whose characters were checked.
  - A change is resolved first: the choices together, against what the installed Caddy accepts (which the root job reads from the program after every upgrade) and against the certificate's key. A change that does not resolve touches nothing. Then its files are written to a staging folder and Caddy validates them there, running as Caddy's own user. Only then are the files in force copied to a root-only journal, the new ones put in place, and Caddy restarted. The service's health check must succeed through it, and the root job's own client must find exactly what was asked for: the certificate and chain, each key exchange group allowed or refused, TLS 1.2 and each of its suites allowed or refused, a hybrid group chosen where one is allowed, port 80 closed or redirecting, HTTP/3 advertised or not. In FIPS mode, a client that offers only ChaCha20 must be refused. Otherwise the journal's files are restored.
  - A change that may shut out the browser that asked for it (a TLS version, group or suite taken away, FIPS mode turned on, a self-signed certificate or one from another authority, or any change while another waits) stays in force for three minutes, and is kept only once that browser confirms it on the page over a connection to the new settings. Without the confirmation, the root job restores the journal's files by itself, whether or not any browser is open. A change interrupted before it was proven is undone by the next run. Removing the request file is the local way back: the defaults are then applied without waiting for a confirmation.
  - The root job proves the policy in force again whenever the configuration, the certificate, Caddy's program or its process changes, and at least every hour. A failure raises `tls_failed`, and the page names what did not match. The root job never weakens a policy to make it pass. It also raises `certificate_expiring` once the served certificate is within a fifth of its lifetime of its expiry, and never more than 30 days before it, so that a 90-day certificate is flagged at 18 days and a one-year certificate at 30.
  - **Certificates from Let's Encrypt** are ordered by a separate program, never by root and never by the service. Root provisions what the method chosen needs in `/etc/visitor/acme/`: for DNS-01 the provider's credentials (`<provider>.env`, with any key file it names), for a CA that demands one the account binding (`eab.key`), and optionally `acme.conf` (resolvers, and another CA). Once a hostname is chosen, the root job installs the `lego` package, lists its DNS providers (`lego dnshelp`), creates the user `visitor-acme` with its home `/var/lib/visitor-acme/` and the folder of HTTP-01 challenge files `/var/lib/visitor-acme-http/`, which Caddy serves at port 80, gives that user's group read access to the credential files, writes the job (`/etc/visitor/web/acme.json`: the hostname, contact, key type, method, provider, mode, the paths of the credential files and the CA's addresses, never a secret), and starts `visitor acme` as that user, detached. That program holds a lock in its home, runs the method's preflight, runs lego with the credentials in its environment, and writes its result there; for DNS-PERSIST-01 the result names the record lego asked to be published. The root job reads the result and the certificate through `os.Root`, checks the certificate in full, and installs it through the same change as an imported one, confirmation and proof included. A test orders from the staging CA into a folder of its own, from which nothing is ever installed. Orders run once a day; lego renews when the CA's renewal information says, or at a third of the lifetime remaining. Clearing the choice removes the package and keeps the certificate in force. `acme_failed` is raised when orders have failed for a day, or a certificate could not be installed.
  - No request can enable TLS below 1.2, remove forward secrecy, or enable Caddy's admin endpoint. With that endpoint off, nothing in the container can reconfigure Caddy except this run.
- Caddy holds a request for up to 15 seconds while the service's socket is unavailable, so a service restart is a pause for a tablet or a staff page, not an error.
- **One service runs at a time.** The service holds a lock on `visitor.lock` in its data directory for its whole life, and takes it before it touches the database or the socket. A second one started meanwhile waits and does nothing else until the first ends. A start through OpenRC ends only once the supervisor's pid file names the supervisor, so a stop that follows at once always finds it. Every scripted restart of the service, the update run's and provisioning's, holds the update run's lock.
- All file access by the service goes through `os.Root` scoped to the data directory. The two exceptions use paths that the service builds itself: SQLite opens its files by path, and `scp` and `smbclient` receive the paths of the key, the host key and the credentials file.
- **Secrets** live in root-owned files with mode 0600, never in the repository, logs or error pages.
  - A new installation has no such secret: it pulls from a public repository. An installation that follows a private copy has one, its read-only deploy key.
  - The certificate's private key also belongs to root, and is readable by Caddy's group. A key that an Administrator uploads stays in the service's data directory until the root job has processed it, which takes seconds, or as long as an update run in progress takes. The key of a signing request created on the TLS Certificate page stays there until the signed certificate is returned. No page shows a key.
- **The service user's own files** are the exception: what an Administrator enters at run time, and the keys the service generates for itself. They are files in the data directory, owned by the service user with mode 0600, and a settings or secret file is replaced atomically.
  - `auth/`: the settings of the sign-in sources, with the Active Directory account's password.
  - `m365/`: the registration with Microsoft 365 and its private key, which nobody enters: the service generates it.
  - `mail/`: the email settings and the SMTP account's password.
  - `audit/`: the auditing settings.
  - `backup/`: the backup settings, the SSH key pair, the recorded host key and the SMB credentials.
  - No snapshot contains these files, and a restore or a reset leaves them unchanged. A password among them is write-only: it is never shown again after it is saved.
- The service cannot modify its own log. Its output goes to a pipe, and a root process at the other end appends each line to a root-owned file.
- Logs never contain visitor names or email addresses, a password, or a second-factor code. They identify the visit and the user by ID.
- Each requirement in this section is enforced by a test or by an assertion in the end-to-end run, and the container was checked against the CIS distribution-independent Linux benchmark as far as it applies to Alpine in an LXC container. The exceptions are listed among the trade-offs in `docs/DECISIONS.md`.

## Backups, restore and reset

The container is disposable and is never backed up as a whole. One script rebuilds it, so the database is the only thing worth keeping. Backups are an Administrator's choice, configured on one page, and everything is off on a fresh install. While no copy of the record exists outside the container, every Administrator page shows a plain notice that no backup leaves the container and nothing is audited elsewhere. The notice disappears when backups are scheduled to a destination over SSH or SMB, or when auditing to a syslog collector or to the SharePoint visitor log is enabled ("Auditing"). It is a notice and not an alert, because it reflects a choice, not a fault. The same condition marks the setup checklist's step as completed.

The page has a schedule (off, or daily at a time in the first site's time zone), a destination (this container only, SSH, or SMB), and four manual actions: Back up now, Download, Restore, Reset. A backup is due whenever the most recent scheduled time has passed without a successful backup. As a result, a new schedule makes its first backup within a minute, and a failed backup is retried an hour later.

### Backups (**must**)

- One job performs every backup. It writes a snapshot with `VACUUM INTO` to a file named for the weekday (`visitor-monday.db`, in `snapshots/` of the data directory), then copies that file to the destination under the same name. Seven files are kept in each location, each overwriting the file from one week earlier. A snapshot that fails leaves no file.
- Back up now runs the same job, which is also how a new destination is tested. Download takes a fresh snapshot and sends it to the browser. The Backups page shows the last backup's file by its location at the destination: its path in the container, `user@host:folder/file` over SSH, or `\\server\share\folder\file` over SMB.
- **SSH.** The service generates its own key pair once with `ssh-keygen`, and the page displays the public key for installation on the target, so no secret is typed or displayed. The target's host key is recorded on the first successful connection (`StrictHostKeyChecking=accept-new`) and displayed as a fingerprint. If the host key changes afterwards, the copy fails until an Administrator ticks "forget the recorded host key" because the target was rebuilt.
- **SMB.** The password is entered once and never displayed again. It is stored only while SMB is the destination: saving another destination deletes it, which is also how the SMB username is cleared. The copy uses `smbclient`, which needs no mount, and requires SMB 3 or newer with encryption.
- The copy is performed by the system's own `scp` or `smbclient`, run by the service under its own user, with a fixed path, a fixed argument list, an empty environment and a timeout, and never through a shell. Neither program reads a configuration file. The SMB password is passed to `smbclient` in a credentials file, never on the command line.
- Every field an Administrator enters is validated against a strict allow-list before it is stored: letters, digits, dot, hyphen and underscore for host, user, share and domain, plus the forward slash for the folder. No field may start with a hyphen. No input can become a command-line option or a command.
- The backup settings, the key pair, the recorded host key and the SMB credentials are files in `backup/` of the data directory ("Host and process").
- A failed backup raises `backup_failed`, which clears on the next successful backup.

### Restore and reset (**must**)

A restore replaces the database with a snapshot uploaded by an Administrator. A reset replaces it with an empty database: no visits, no NDA text and no enrolled kiosks, while the sites, the settings and the look are kept. Both replace the whole record, so both are hard to trigger by accident and impossible to perform without a trace:

- **An upload is validated before anything changes.** It is streamed to a file in the data directory, opened read-only with `trusted_schema=OFF`, and must pass every check: SQLite's `integrity_check`; the kiosk's `application_id`; a schema version no newer than the running binary's; tables, indexes and triggers exactly as the migrations create them for that version; and Verify. A file that fails is deleted, the page names the check that failed, and the database is not modified.
- **The swap happens at startup.** An accepted upload, or a reset, is staged as a pending file, and the service shuts down gracefully. The supervisor restarts it, and startup moves the new database into place. No request handler replaces a database while requests are running. The old database stays in place until the last step, a single rename, so if a startup is interrupted at any point, the next startup completes the swap. If a staged file cannot be moved into place, it is discarded with an error in the log, and the service continues with its existing database.
- **The record shows that it happened.** The first event of the new database is a `restore` or `reset` event whose replaced head is the last `row_hash` of the chain it replaced. The log line names the Administrator and both heads. The Administrator who performed the operation cannot remove either one. A database that cannot be read is still replaced: in that case the event names no head, the tablets must enroll again, and the log records this.
- **Each asks for confirmation twice.** Each has its own form, and the button works only after the service's host name is typed. The browser restricts the field to that name without a script, and the server checks it again before it reads the file.
- **Everyone signs in again afterwards.** A restore brings back the snapshot's users. After a reset there are no users, so the first account is created again with its default password.
- **A restore keeps this installation's tablets as they are.** A tablet enrolled here stays enrolled, and a tablet revoked here stays revoked, regardless of the snapshot. A tablet known only to the snapshot keeps its state from the snapshot. On an installation with no row for such a tablet, the snapshot's enrollments return, including any tablet revoked after the snapshot was taken; revoke it again on the Kiosks page.

Limit of a restore: an uploaded database whose chain was rebuilt from the start passes Verify. This is the limit stated for the chain in "The record", and the same anchors address it: the `restore` event and the log line cannot be avoided, and a head recorded before the restore will not be found in a rebuilt chain.

### Safety copies (**must**)

Before the database is migrated, restored over or reset, the service saves a copy of it in the data directory, named for the operation that follows: `before-migration.db`, `before-restore.db`, `before-reset.db`. A newer copy replaces an older copy of the same name, and the scheduler deletes each copy after seven days. A copy that could not be finished is deleted.

## Perpetual automatic updates

The container updates itself, unattended, every night unless an Administrator configured other days or another hour, and rolls back if the service is unhealthy afterwards. There is no CI system: code is checked in the lab and pushed to GitHub. A release is a version tag on `main`. The container fetches the newest one, builds it from vendored source, and swaps it in.

Releases are not signed. The container trusts the repository: anyone with push access to it can ship code to the kiosk. That single trust root is protected where it lives: multi-factor authentication on the GitHub account, rules on `main` and on the release tags, a read-only fetch, and the rule that a release tag must be on `main`.

Manual tasks: run the release command, merge Dependabot's pull requests and release them, and renew the certificate once in its lifetime. Everything else stays current automatically: Alpine, Caddy, the Go toolchain and git through each run's package upgrade, the standard library through a rebuild of the running release, the schema through the migrations at startup, the kiosk page through its own reload, and the tablet through its MDM. Dependabot's pull requests are never merged automatically, because without CI nothing tests them automatically.

### Releasing (**must**)

- `scripts/check.sh` is the single quality gate: formatting, `go vet`, `staticcheck`, `shellcheck`, the search for em and en dashes, the tests with the race detector, both pages run in a headless browser, the coverage floor, `govulncheck`, the time budgets, and a release build. It runs where Go is installed, which is a lab container and never the workstation.
- The tests of a package run in parallel and in a random order. Every test starts with `t.Parallel()`, or says in its comment why it cannot (`Not parallel:`), and a test holds every test to that. A failed run prints the seed of its order. The time budgets of the kiosk handlers, the staff handlers and the store's own methods run after the other tests, one package at a time, so that nothing else runs on the builder while they are timed.
- The check fails when the tests run less than 85% of the statements of the service's own packages. The test doubles and the lab's driver are not counted.
- `scripts/release.sh vMAJOR.MINOR.PATCH` is the only way to create a release. It refuses to run if the working tree is not clean or not level with `origin/main`, if `CHANGELOG.md` does not begin with the version's section, or if the tagger's address is not a GitHub noreply address. It then runs the check and the end-to-end test, and only when both pass does it create the annotated tag and push it. A run that the lab recorded as passed on that commit in the last day is not repeated: the lab records a pass only for a working tree that is exactly a commit. A tag therefore means "this commit passed". There is no Git hook.
- Finally, the script creates the release page on GitHub, named for the tag, with the release's section of `CHANGELOG.md` as it is in the tagged commit. `scripts/release.sh page vMAJOR.MINOR.PATCH` creates or updates only that page, for a tag that is already on GitHub.
- Modules are vendored and committed. Every build uses `-mod=vendor`.
- `main` on GitHub rejects force pushes and deletion, and tags matching `v*` cannot be moved or deleted. The kiosk does not rely on those rules alone: its fetch never forces, and a run stopped by the fetch raises `update_failed`.

### Update run (**must**)

The update run is one script that runs as root, `deploy/update/visitor-update`, whose comments document its steps. It must meet these requirements:

- **When.** Root's per-minute cron job starts it when the schedule makes it due and passes it the schedule's delay. The run first waits a random time of up to that many minutes (30 minutes unless an Administrator chose otherwise), so that installations do not all hit the mirrors at the same time. When an Administrator presses Update now, it starts within seconds. Only the scheduled run waits. With automatic updates off, the script runs only on Update now, and that includes the package upgrades. An unknown argument starts nothing. One run works at a time: a run that finds another in progress waits for it, and one that has waited five minutes ends with exit code 75, having done nothing.
- **What it shows.** The run writes its progress, step by step, to `/var/lib/visitor-update/log`, which the Updates page displays as it is written. Any credential in the repository URL is removed before a line is written. At the end, the run appends the file to `/var/log/visitor-update.log`, which keeps one year of runs.
- **Output format.** Each line the script writes itself consists of a timestamp and at most 60 characters, so that no line wraps in an 80-column console. A step is named by its action (`Building v1.2.3`), an outcome is a sentence (`Built v1.2.3 in 40 seconds.`), a release is referred to by its tag, and its full name is printed once (`Build:`, `Installed:`). The first line states what started the run. A run that stopped names the step at which it stopped, prefixed with `ERROR:`. The last line is one of `Update completed`, `Update failed`, `Update check completed` and `Update check failed`, which tells the page that the run has ended. Output from the tools between these lines is passed through unchanged, and the package index is fetched silently. The Updates page shows the last run's notes under its end time, in the date and time format of the staff pages.
- **Update check.** Check for updates starts the same script with `--check`. It goes through the same steps as a run but acts on nothing it finds. It reports what a run would install, and ends as completed if it reached the end, whatever it found. An update check raises no alert and clears none. A run that finds nothing newer behaves like an update check and takes about a second.
- **The packages.** `apk upgrade --available` from the official repositories, and a restart of Caddy if its executable changed.
- **The fetch** retrieves `main` and the release tags from the repository URL in `/etc/visitor/repository`, a file readable only by root because a URL can contain a password, or else from the project's own repository. It uses HTTPS with no credential, or SSH with a read-only deploy key and that host's pinned key. It never forces: if `main` moved backwards or a tag moved, the run stops. The copy it fetches into, `/var/lib/visitor-update/repo.git`, is readable only by root and is a cache: a run that finds no repository there makes it again. Every run sets the mode of the address file and of the copy, and removes a lock file that a fetch cut short left in the copy; its fetch starts none of git's background housekeeping. A failed fetch stops every run except the daily start, which rebuilds the running release from the copy and then ends as failed.
- **The target** is the highest `vMAJOR.MINOR.PATCH` tag that is on `main`, is higher than the running release, and is not recorded as failed. If there is none, the running release is rebuilt when the Go package changed or when the processor is of a different level than the one the release was built for.
- **The build** runs from a clean export, as a dedicated build user at the lowest scheduling priority, with `CGO_ENABLED=0`, `-trimpath`, `-mod=vendor`, `GOPROXY=off` and `GOTOOLCHAIN=local`, and on x86-64 targets the level of the container's own processor (`GOAMD64`). Tests do not run here, because they ran before the tag was created.
- **The swap.** Each release is its own folder containing the binary and its own Caddyfile, service script, log rotation and update script. A single link, `current`, is switched to it with one rename. Everything the system uses from a release is reached through that link, so the scripts and the configuration are updated, and rolled back, together with the binary. All files of a release are on disk before the link moves. A configuration that Caddy rejects, or a script that the shell cannot parse, is never switched in.
- **The health check.** `/healthz` is polled through Caddy for up to 60 seconds until it returns 200 with the target's version. On failure the link is switched back, and the tag is recorded as failed together with the Go version that built it, so that afterwards only a higher tag, or a rebuild with a different Go version, is tried. If the previous release fails the same check, a system package is the cause: the run reports this and stops. On success the previous release is kept and older ones are deleted.
- **A run cut short.** Before the switch the run writes the release it switches in and the one it replaces to `/var/lib/visitor-update/pending`, and removes the file after the health check's verdict. A run that finds the file starts that release again and finishes its health check and any rollback before anything else; the daily start runs whenever the file exists, because it needs no working binary. An update check leaves the file to the next run. The output of a run that a kill or a power cut ended is appended to `/var/log/visitor-update.log` by the next run.
- **The outcome** is written to a root-owned status file that the service reads. A failed step raises `update_failed`. So does a newest release that is recorded as failed, for as long as it remains the newest: the alert means that the newest code is not the code being served.

The container shares the host kernel, so no update requires a reboot. A release built for a processor level does not start on a processor of a lower level, which can happen when a container is moved to another host. In that case, and when a run was cut short after its switch, root's daily job starts the update run. For the first it rebuilds the running release immediately and does nothing else: it upgrades no package and installs no newer release. For the second it finishes the health check of the release that run switched in, and rolls it back if it fails.

A broken system package cannot be rolled back automatically, because Alpine keeps only the newest version of each package. The kiosk stays down until a person fixes the package or an upstream fix arrives. The records are not at risk, because a package update never touches the database.

### Rules that keep updates safe (**must**)

- Migrations only add: a new table, a new index, or a new column that is nullable or has a default. Nothing is renamed, dropped or changed in type, and every statement names its columns explicitly. An older binary therefore runs against any newer schema, so a rollback is safe however many releases apart the two builds are. Each migration runs in a single transaction.
- `GOTOOLCHAIN=local` means Go never downloads a toolchain, and `GOPROXY=off` turns any download into a build error. With cgo off, a Go build runs no code from the modules it compiles, so no further sandboxing is needed.
- The build user has no access to `/var/lib/visitor/` and no login shell, and the service user cannot write to the binary or the build directories.

### Alerts

An alert appears in three places: as a code in `/healthz`, as a banner on every Administrator page that shows the same list, and as an error in the log. While email is enabled and the Notifications page has an alerts address, each change to the list is sent to that address ("Notifications"), by email only. A container that is down, or whose outgoing mail fails, sends no email: a monitor can be pointed at `/healthz` at any time without any code change. The alerts of the four destinations (`mail_failed`, `teams_failed`, `syslog_failed`, `sharepoint_failed`) are stored while they are raised, so a restart of the service does not clear them.

## Operations

- **Provisioning.** `deploy/provision/` is one idempotent script that turns an empty Alpine container into a working kiosk; a second run changes nothing. The container has no clock of its own and uses the host's clock. The script installs the packages, creates the users and the data directory, and on its first run records the repository it was cloned from as the repository the kiosk follows for updates; a later run changes that record only from the seed folder, and says so when its clone came from another repository. It installs any files the operator placed in an optional root-only seed folder (a certificate and its key, the settings file, the address of a different repository, a deploy key), and creates a self-signed certificate if none was provided. Finally it runs the update script once. That run builds the first release exactly as it builds every later one, and adds the root job to root's crontab.
- **Rebuild.** Create a container from the empty template, provision it, sign in as the first account, and restore the newest snapshot, which restores the users and the kiosks. Then configure again the settings that no snapshot contains, which are the settings that "Configuration" names as stored outside the database: `deploy/README.md` lists them page by page. Visits recorded after the snapshot are lost. If the old container's disk is still readable, nothing is lost: provision the new container, stop its service, and replace its `/var/lib/visitor/` with the old one before the service is started again. `deploy/README.md` has the steps.
- **Logging.** The service log is `/var/log/visitor/visitor.log`, rotated weekly and kept for two years. Fields: time, level, request id, route, status, duration, kiosk id or user id, and visit id. A request whose handler panics is answered with status 500, and its line is an error that adds the panic and its stack. When a tablet's request carries a cookie that the service does not recognize, the log line records that fact. The web server logs no request at all, not even one that failed: Caddy keeps no access log, and its log of the requests that ended in an error is turned off. Caddy's own log, `/var/log/caddy/caddy.log`, holds only what Caddy reports about itself. Every line of the service log is also forwarded to a syslog collector when one is configured ("Auditing").
- **Retention.** The scheduler purges `visitor_detail` rows older than the configured period, within a minute of a row passing the limit or of the period being shortened. When more than 500 visits are due, each minute takes 500. A purged visit's details still exist in these places: in the scheduled snapshots for seven more days; in a snapshot made with Back up now while scheduled backups are disabled, until a later snapshot on the same weekday replaces it; in a safety copy for up to seven days; in any file an Administrator downloaded; as name and company in the mailbox of everyone notified of the visit; in full in the SharePoint visitor log for as long as the tenant keeps the item; and at the backup destination for as long as that destination keeps its own history. The documented retention period has to account for the longest of these.
- **Export.** The CSV export for a date range (all sites for an Administrator, the Host's own sites for a Host) is the evidence of visitor and physical access logs that an assessment requires. It is formatted in memory from one read of the record and sent after the read has ended, with its length, so that a download cut short cannot pass for a complete file. Sending stops at the first failed write or a cancelled request. Its log line records the rows selected (`exported`), the rows the connection accepted in full (`written`) and, when it stopped early, why (`stopped`).
- **Tablet replacement.** Revoke the old kiosk and enroll the new one. No data moves, because no part of the record is stored on the tablet.
- **Certificate.** The certificate is issued by the organization's own certificate authority and imported on the TLS Certificate page, in whatever files the authority or Windows produced. Its key is RSA of 2,048 bits or more, or ECDSA on P-256 or P-384; a certificate with any other key is rejected. The page can also generate the private key and the CSR, so the key never leaves the kiosk. Renewal is the same import. A kiosk with a public hostname can have its certificate from Let's Encrypt instead, by DNS-01, HTTP-01 or DNS-PERSIST-01, renewed by the kiosk itself; `deploy/README.md` has the setup of each.

## Performance requirements

The workload is a handful of visits per hour, so the targets aim for a kiosk that feels instant on a modest tablet and a service that stays small.

| Budget | Target |
| --- | --- |
| Kiosk first load, total transfer | Under 100 KB compressed, with a site's full list of 1,000 suggested names in the page |
| Kiosk screen-to-screen transition | Instant, with no network request between screens |
| Requests per load of the kiosk page | 4 or fewer, including the favicon |
| Server handler time, 99th percentile | Under 50 ms |
| Service memory at idle | Under 50 MB resident |
| Cold start to healthy | Under 2 seconds |
| Release binary | Under 30 MB |

The first-load size and request count exclude files uploaded by an Administrator: the logo and the background are requested after the page renders, and the browser caches them permanently.

How to meet them (**must**):

- Static assets are embedded in the binary and served under `/static/{version}/` with `Cache-Control: public, max-age=31536000, immutable`. A new release busts the cache without a hashing step or build tooling. The stylesheet is the one asset an Administrator can change, and it is served the same way under `/look/{look}/`.
- HTML is served `no-store`.
- Caddy handles compression and HTTP/2; the Go service does neither. HTTP/3 is off by default: Chrome does not use it with a certificate from a private root, and enabling it would open UDP 443 for no benefit.
- The check enforces the handler time, the time of the store's own methods (`TestStoreTimeBudget`) and the binary size as absolute budgets, with no stored baselines.
- The check holds the query plan of every hot path (`TestHotPathPlans`): a plan that scans a table it should search, or sorts what an index already orders, fails it. The plans are the same on a fresh database and on one the Optimize task has analyzed.

How they are measured (not part of the check: the builder is shared, and the numbers need a person to read them):

- The store's benchmarks cover each workload: the kiosk's requests, the Dashboard and the visit lists, accounts and directories, the scheduler's minute, and the long reads (the export, Verify, a snapshot, a restore), on a fixture of a chosen number of visits.
- `BenchmarkExport` (internal/admin) measures the export over a real connection at 20, 5,000 and 100,000 visits: first and last byte, CPU, peak heap, and the return after a client leaves. `BenchmarkStaffPages` measures the staff pages that grow with their data (the Users page at 100 Hosts and 50 sites, a saved row, the Dashboard, Visits, Expected Guests, Updates), with their sizes.
- The contention suite (build tag `contention`, `TestContention`) runs the tablets beside the health route's write probe, spread and in a burst, and nine scenarios of tablets and staff against one store, from a single client to a stress load and the tablets beside each long staff task, and reports each kind of request's percentiles, the failures and timeouts, the waits of both connection pools, the peak heap and the size of the file and its log.
- `scripts/lab/bench` compares a base revision with the working tree: both run alternately, three times each, and `scripts/lab/benchcmp` reports the medians, their spread and a Mann-Whitney test. A change counts only when it is significant, which three runs can show only by every run of one side lying beyond every run of the other, and larger than 5%, about three times the largest difference measured between two runs of the same code.

## Repository and testing

One repository holds the service, the frontend, the deployment scripts and the lab harness, so a single commit describes the whole system. `cmd/visitor` only wires components together; `web/` is the embedded frontend; `migrations/` holds the numbered schema migrations; `deploy/` holds what runs on the container; `scripts/` holds the check script, the release script and the lab harness.

Each package under `internal/` states its job in its package comment, and `cmd/visitor/rules_test.go` lists every package with exactly what it imports, so an import added or dropped changes the list too. The rules among them:

- `visit`, the domain (types, validation, canonical serialization, hashing), does no I/O. `brand` and `atomicfile` import nothing.
- `store` is the only importer of the SQLite driver, `auth` of the OIDC and LDAP modules, and `certs` of the PKCS #12 module.
- `backup` is the only package of the service that starts another program. `apply` is the root job, which decides whether each container-level change that `system` describes is applied.
- `kiosk` holds the handlers for guests and `admin` the handlers for staff.
- `notify` decides who is notified of what: it follows the check-ins in the record, the expected guests and the alerts, and passes each letter to `email` and each Teams notification to `m365`.
- `settings` holds the settings saved by an Administrator: loaded, validated, kept in memory for every request, and changed in one place. `media` holds the uploaded logo and background: validated, stored as files, served as images. `web` holds the middleware, the health route, the alerts, the theme and its stylesheets. `sched` is the scheduler. `pace` gives each delivery of the email, Teams and visitor log followers its deadline, and holds a follower back while its server has asked it to wait. `audit` is the sender that forwards every log line to a syslog collector and the follower that keeps a SharePoint list in sync with the record.
- `oidctest`, `ldaptest`, `smtptest`, `syslogtest`, `m365test`, `browsertest` and `storetest` are the test doubles, the browser driver and the migrated test database, which a test can make fail at a statement it chooses. They serve the tests and the lab and are never compiled into the binary. `smtptest` and `syslogtest` import `ldaptest` for the test certificate, and `m365test` gives a test a tenant of the Microsoft 365 stand-in with the registration in it.

Code standards (**must**):

- Packages are small with one clear job.
- Errors are wrapped with context and handled once. No panics outside `main`. No global mutable state.
- Every exported identifier has a doc comment. Comments explain why, not what.
- Handlers depend on small interfaces, so tests run against a real in-memory or temp-file SQLite database, not mocks.
- Shell scripts are POSIX `sh`, pass `shellcheck`, and start with `set -eu`.
- No em dashes or en dashes anywhere: code, comments, templates, guest-facing text or documentation.
- Dependencies point one way. `kiosk` and `admin` never import each other. Each accesses the store through its own small interface, which lists every operation it can perform on the record. `cmd/visitor` is the only place that wires concrete types together. `cmd/visitor/rules_test.go` enforces the full import direction, the "only importer" rules above, the restriction of `os/exec` to `backup` and `apply`, and the dependency budget for `go.mod`. A new package gets its rules in that file.

Done means demonstrated (**must**): a requirement in this guide is met only when a test or a step of the end-to-end run demonstrates it, not when the code for it exists. Tests are named for what they prove. Wherever the real component fits in a test, they run against it: a real SQLite file, a test directory server that speaks LDAP over TLS, a test identity provider, a test mail server that speaks SMTP over each connection type, headless Chromium for the two page scripts, and the root job in a container simulated with folders. The following must stay proven:

- every route, with its negative cases, and every staff route as each role, as a disabled user and as an unauthenticated user;
- the canonical serializer against its golden vectors, the triggers, and each problem Verify detects;
- each sign-in source, the attempt limits, the first account, and the second factor against the RFC 6238 test vectors;
- one rejected restore upload for each validation check, then an accepted restore and a reset;
- an upgrade from version N-1 to N and a rollback, with the chain verified each time;
- a purge, by searching the bytes of the database file and its write-ahead log for the purged name;
- the handler budget, timed against a record of 5,000 visits;
- every certificate file format, with fixtures that the tests generate and never commit;
- a message compared byte for byte, the HTML of every letter checked against its rules, and each delivery method with the errors its server returns;
- notification routing: each rule that decides whom an arrival is for, a delivery method that fails and recovers, email turned off and on, and a restore;
- both pages' scripts, run in the browser, and each script's line budget;
- the deployment itself, by the end-to-end run below.

The items that no lab can demonstrate are listed in `docs/DECISIONS.md` under "What the lab cannot show", and the items an organization settles before production under "Before production". The code does not wait for any of them.

## Lab test harness

The harness has API access to a lab Proxmox host and uses it to create, test and destroy containers. All building and testing happens there, so the workstation needs only git, a POSIX shell, SSH and curl. The harness gives each container a throwaway SSH key at creation and works in it over SSH.

| Command | What it does |
| --- | --- |
| `scripts/lab/check` | Runs `scripts/check.sh` in a Debian builder container (16 cores, 8 GB of memory) with the Go release that `go.mod` specifies. Takes about a minute |
| `scripts/lab/go` | Runs one Go command in the builder against the working tree and copies the changed files back |
| `scripts/lab/run` | Runs one shell command in the builder against the working tree |
| `scripts/lab/mutate` | Plants one small fault at a time in the service's code, runs the tests that execute the changed statement, and lists the faults that no test noticed. It measures the tests and is not part of the check. A run over every package takes about five minutes; `-since COMMIT` tries only the faults in the lines changed since that commit, in under a minute |
| `scripts/lab/bench` | Builds the benchmarks of one package (the store's by default) of a base revision and of the working tree, runs them alternately and compares them with `scripts/lab/benchcmp`. It keeps the raw results in `.lab/bench/` and stores no baseline. Not part of the check |
| `scripts/lab/e2e` | Tests the whole deployment in fresh Alpine containers, then destroys them. Takes about six and a half minutes |
| `scripts/lab/show` | Keeps one kiosk running with the working tree's build. The kiosk is provisioned once, then updated to each new build by its own update run, keeping its record, users and settings. `--new` replaces it with a fresh kiosk |
| `scripts/lab/reap` | Destroys any harness container older than 24 hours, and with `--all` every harness container |

The end-to-end run provisions each of its kiosks from an empty template with the same script an operator runs. The builder simulates everything around them: a bare Git repository in place of GitHub, a throwaway certificate authority, a stand-in for Entra ID and its tenant (including the mailbox), a stand-in Active Directory over LDAPS, a stand-in mail server over STARTTLS, and a small Go program, `scripts/lab/driver`, that acts as a staff browser and a lobby tablet. The driver judges an action by the page's structure: its status, and a notice in the status slot or, for a failure, in the alert slot. It reads a notice's words only where they are the result shown: a sync's counts, a person named, a refusal's reason. A second container provides an SSH account and an SMB share that requires encryption. The run executes four scenarios in parallel, each on its own kiosk: updates, a day of work, a rebuild from a snapshot, and setup from a clone alone. A scenario waits for another only where it needs something the other created. `scripts/lab/e2e` names each scene it plays. Together they show:

1. **Updates:** a kiosk that the previous release provisioned, from that release's own `deploy/` folder, is updated to the working tree by that release's update run, so an upgrade from the last release is shown on a real container; a broken tag is rolled back, not rebuilt, and the alert is raised; a tag that is not on `main` is ignored; a fixed tag is deployed and the alert is cleared; a rebuild happens when the Go version changes.
2. **A visit and the transport:** a check-in and a check-out over HTTPS, the chain verified, and the container configured as intended: TLS 1.3 only, the HTTP redirect, no forged client address accepted, no secret or log readable by the service's user, and nothing listening except Caddy.
3. **Staff:** the first account forced to change its password; the registration with Microsoft 365 configured with a certificate the kiosk generated; both directories enabled; a person present in both directories mapped to one account; an administrative account that is kept separately in each directory linked by its address, and still one account after a sync from the Users page; a Host who sees their own site and is refused access to another; an expected guest checked in from the tablet; and the site's groups from both directories among the suggestions.
4. **Notifications:** by SMTP, a test message, the person visited notified of a scheduled guest and of the arrival, and a front desk notified of a guest for a person the site does not know; through Microsoft 365, a test message, the person a walk-in names, and the alerts address notified of an alert raised and cleared; in Teams, a test notification to an Administrator who signs in with Entra ID, the person a walk-in names notified in addition to the email, and a person for whom the app is not installed, who is counted, raises no alert and is still notified by email.
5. **Log forwarding:** over TLS to a collector with a certificate from a private authority; the log line of the settings save itself arrives with the kiosk's host name in its syslog header, and the Administrator's next action arrives a moment later.
6. **The visitor log:** enabled for a list on a site that the registration has write access to; an item for the guest created within a minute of the check-in, with the same fields as the export; and the item updated after the check-out.
7. **Backup and rebuild:** a snapshot delivered over SSH and SMB, the kiosk destroyed, a new kiosk provisioned and restored, and the chain verified against the chain head recorded on the first kiosk.
8. **Idempotence and the budgets:** a second provisioning run changes nothing; a reset; idle memory and cold start within their budgets.
9. **Setup as the README describes:** a kiosk set up from a clone alone, with no key, certificate or settings.

Guardrails (**must**):

- Lab settings (API URL, certificate fingerprint, token, node, storage, bridge, VMID range, templates) come from a `.env.lab` file that is in `.gitignore`. Nothing about the lab is committed.
- The scripts refuse to run unless the API host is the one the file allows and its certificate has the recorded fingerprint. Production Proxmox clusters are never a target.
- Every container the harness creates has the tag `visitor-kiosk-lab` and a VMID inside the configured range. The scripts refuse to stop, modify or destroy anything that lacks either. The lab has no resource pools and its token is not limited to these containers, so this check is the only safeguard.
- The end-to-end run destroys what it created on exit, including on failure or interrupt. A run that was ended without its exit leaves a record of its containers, and the next run destroys what the record names before it creates anything. A record names a container by its VMID and the role it was requested for, and a container is destroyed only when it has the harness's tag and its description names that role, so the builder and the kept kiosk are never taken for a container of a run.
- Two containers persist between runs: the builder, and the one kiosk that `show` keeps running. `reap` removes both once they are a day old, and the next run recreates them, the kiosk with an empty record. The builder simulates GitHub and the PKI for the persistent kiosk in a separate folder that no end-to-end run touches.
- Proxmox's Alpine template has no SSH server, so the harness builds its own lab template once: the official file, verified against the checksum Proxmox publishes, plus an SSH server and the DHCP client setting described in the next item. It is the only file the harness keeps on the host's template storage; building it again removes the previous one.
- Every lab container has a MAC address derived from its VMID, and the lab template's DHCP client identifies itself by that MAC address alone. A container recreated under the same VMID therefore gets the same lease, and the lab uses one lease per VMID however often a run is repeated. The harness reports a VMID that comes back with a different address. A production kiosk is built from the official template.
- Lab runs never use production secrets.
- The harness commands take turns: a command waits until the one before it has ended, in the same working tree or in another working tree of the clone, which uses the clone's `.env.lab` and lab state. The commands share the builder, where each puts its own tree in `/src` and builds with the one build cache. The builder keeps one copy of `vendor/` outside `/src`, named after its content, and a tree whose `vendor/` is unchanged is sent without it.
- A harness command stops, and creates nothing, when it cannot read the node's list of containers or the configuration of a container in its range, or when a container there is still being created.
- Before every run the builder empties its temporary folders and, when less than 2 GB of its disk is free, its build cache. A run that still has less room stops and says so before it builds anything.
- Developers run `scripts/lab/check` before any commit that changes code, `scripts/lab/e2e` before any commit that changes `deploy/`, and `scripts/lab/show` after every commit.
