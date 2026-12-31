# Routes, settings and limits

The routes, settings and limits are the contract: changing one requires an entry under "Decisions" in the file of its subject.

## Routes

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

The web server takes each path for one of three audiences, the kiosk's routes above, the four routes that any caller may ask, and the staff pages, which are every other path, and can restrict the first and the last to networks (`web-server.md`, "Audiences" and "Networks"). The health route is for monitoring, the update run and the tablet's page, from any network: it reports the service's state, the build version, the digest of the agreement text and the codes of the alerts, and names no person, address or setting.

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
| Backups | `backups.md` |
| Users | Accounts, roles, a Host's sites, second factor reset, local accounts; Sync directories while a directory is a source. An Administrator cannot change their own role or disable themselves |
| Authentication | Entra ID and Active Directory, each with its two groups; each site's name-suggestion group; Sync directories |
| Microsoft 365 | The single registration ("Microsoft 365"), its certificate, Test connection, the Teams app, and the admin center setup steps |
| Notifications | Email delivery, addresses, a test message ("Email" in `notifications.md`) and the addresses that the mail server refused; Teams notification and a test to the user's own Teams ("Notifications" there) |
| Auditing | Log forwarding, with a test message and the certificate the collector may require, and the SharePoint visitor log, each with its settings and state (`auditing.md`) |
| Sites | Add, edit (name, time zone, front desk email address) and remove sites. Adding rejects an existing code |
| Settings | Organization name, public address, how long guests' details and the logs are kept |
| Appearance | Mode, theme, welcome message, background and logos, each saved separately |
| Web Server | TLS versions, key exchange groups, cipher suites, the HTTP versions, compression, port 80, the `Strict-Transport-Security` header, the names it answers to, whether the TLS server name must match and whether each name serves the staff pages or the kiosk alone, client certificates with their trusted CA certificates, the networks of the staff pages and of the kiosk, the trusted proxies and the listening addresses, one section at a time and saved together; Verify now, Refresh capabilities, the settings in force and the web server's configuration (`POST /admin/web/check` makes the two requests and changes no setting) |
| TLS Certificate | The active certificate beside how it is renewed (Let's Encrypt or by hand) and any pending CSR; then one way at a time to replace it: Let's Encrypt, import as PEM, DER or PKCS #12, a private key and CSR generated here, or self-signed |
| Updates | The running release, the last update run and its output, the schedule, the components, Update now, Check for updates |
| Database | Properties, tuning, maintenance (check, checkpoint, optimize, compact), restart |
| Service Log | The service's log, newest first, by date, level and text: the last two weeks, without the staff pages' own refreshes, until the reader chooses otherwise. A download of every matching line |

## Configuration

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
| Web server | Web Server | Values from fixed lists, those the installed Caddy lacks disabled, and those the selected post-quantum mode refuses disabled while it is selected. Defaults: TLS 1.3 only; post-quantum key exchange preferred (X25519 + ML-KEM-768, X25519, NIST P-256, NIST P-384); FIPS 140-3 mode disabled (the other setting: Required); HTTP/1.1 and HTTP/2 on, of which one can be turned off, and HTTP/3 off; port 80 redirects to HTTPS (the other settings: ACME challenges only, disabled); HSTS enabled for one year without subdomains, and on an installation set up before the setting, two years with subdomains; Caddy's own timeouts; Zstandard and gzip; every name answered, by the staff pages and the kiosk alike, and no matching TLS server name required; no client certificate asked for and no client CA trusted (the other settings: Optional, Required; at most 8 CA certificates, each pasted as PEM text of at most 16 KiB); the staff pages and the kiosk open to every network; no trusted proxy; every address listened on. FIPS mode needs a Caddy built with a Go Cryptographic Module that has a FIPS 140-3 certificate; platform coverage stays the operator's attestation. |
| Certificate | TLS Certificate | The served certificate, key and chain; or Let's Encrypt: hostname, contact, key type, validation method, accepted subscriber agreement, renewal on or paused; for DNS-01 the DNS provider and a value for each of its variables, which no page shows again. |
| Update schedule | Updates | Automatic or not, days, after which hour, maximum random delay (none, 15 or 30 minutes, 1 or 2 hours). Default: every day after 02:00, up to 30 minutes. |
| Log retention period | Settings | Days the service log and the update run's log are kept: 90 on a new installation, two years on one first set up with a release that had no such setting. |
| Database tuning | Database | A file next to the database, read when it is opened. |
| Logo and background | Appearance | Files in `media/` of the data directory, not in a backup. |

For the first four, the service writes a request into `system/` of the data directory and the root job applies it within seconds (or after an update run in progress), or rejects it with a reason (`web-server.md`). The backup settings, the sign-in sources, the Microsoft 365 registration, the email settings, the auditing settings and the DNS provider's credentials for Let's Encrypt are each a separate file in the data directory, because they hold secrets or name what this container connects to; no snapshot contains them (`web-server.md`).

Only root writes the web server configuration, the certificate and its key, the update run schedule, and the repository the kiosk follows (with a deploy key if it is private). No page touches the repository or its key.

Provisioning can supply `/etc/visitor/visitor.env`:

- One `KEY=value` per line, read literally and never executed as shell.
- At startup, each of `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS` applies only to a setting that has never been set, even if an Administrator later clears it. The retention period that a new installation starts with does not count as set. A value that cannot be applied is logged and blocks nothing.
- The first site's time zone becomes the container's. Without a supplied certificate, the address's host name goes into the generated one.

Paths are not settings: the socket is `/run/visitor/visitor.sock` and the data directory is `/var/lib/visitor/`.

## Limits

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
| Logo | 1 MB; a PNG, a JPEG, an SVG, a GIF or a WebP |
| Background | A PNG, JPEG or WebP of 8 MB; a GIF, MP4 or WebM of 64 MB, on its own route, which also sets its own read deadline; a picture of 8,192 pixels per side |
| Names the web server answers to | 16, each a host name or an IP address |
| Admin networks, kiosk networks, trusted proxies | 32 entries a list, each one IPv4 or IPv6 address or CIDR range of at most 64 bytes |
| Selected listening addresses | 16, each an address of the server |
| HSTS maximum age | 1 hour, 1 day, 7 days, 30 days, 6 months (180 days), 1 year (365 days) or 2 years |
| A value of a DNS provider's variable | One line of 1 to 4,096 bytes, no control character, no space at either end; 16 KB for one provider's values together |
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
| A message | HTML under 80 KB; an embedded logo of at most 200 KB, PNG, JPEG or GIF; 20 seconds to send by SMTP; through Microsoft 365, 15 seconds per call and 15 for a token request |
| An SMTP session | 64 KB read from the server, the TLS handshake included; a page shows the first line of the server's response, at most 300 characters |

## Decisions

- **Nothing is required to start, and the settings file is applied once.** The service cannot refuse to start for want of settings set on its own pages, and a file read at every start would restore a retention period an Administrator had cleared. The period a new installation starts with gives way to the file's, because nobody chose it.
- **A new installation keeps guests' details for two years and its logs for 90 days; an update leaves the period of an installation's details as it is and keeps its logs for two years.** Owner decision (2026-12-25). Without a period, a kiosk that nobody configured further keeps everything for good, while an update that shortened one would delete what its Administrators never decided to give up.
- **The logs are kept for at least 30 days.** Whoever takes over an Administrator's session could otherwise have root delete the trail of it within a minute. The change of the period is itself logged.
- **The root job deletes the logs past their period, not logrotate.** The period is chosen on a page; the root job takes such choices already, while logrotate would need a file that root writes for each change.
- **One function checks every line of typed text, and every name a sign-in source supplies.** A copy that omitted the check would let a control character into displayed text; a directory's names are cleaned on receipt, because a check-in rejects a Host name that breaks the rule.
- **The heading above the agreement is a setting, not part of the published text.** A heading inside the text would make each change of a few words a new NDA version; in return the record does not show which heading a guest saw.
- **The mode is a separate choice.** A look that carried its own mode would change how every tablet displays when only its colors are wanted.
- **Paper gets the light palette.** A browser prints no backgrounds unless asked, so dark mode's pale ink would be printed on white, and a visit's record is made to be printed.
- **Muted text, field borders, state colors, hover colors and the backgrounds that ink is read on are mixed to a target contrast, not a fixed proportion.** A fixed proportion gives 4.5 on one palette and 4.1 on another, and a fixed darkening left an orange accent at 3.1 with its text. An ink at the minimum leaves the page, the fields and the notices the surface's own color.
- **A palette is dark when its ink is lighter than its surface.** A middle gray reads with black ink as well as with white; judged by the surface alone, a valid palette of black ink on such a gray got a darker page behind its cards, where its text had a contrast of 2.9 against the 4.5 required.
- **Every field has a border in the edge color.** A field told from its card only by a slightly different fill fails the 3 to 1 a control's boundary needs.
- **No text is dimmed.** A lowered opacity takes any color below its tested contrast.
- **The accent is mixed with ink where it is text.** Requiring 4.5 of the accent itself would reject palettes whose accent is a good fill, and would still leave a link in a tinted notice under 4.5.
- **The theme is data, never a CSS rule.** A color is seven characters that parse as hex and every other choice a word from a fixed set, so the Appearance page cannot inject CSS into every page.
- **The stylesheet draws a drop-down list,** because WebKit otherwise draws its own box next to fields the theme has drawn.
- **One vendor prefix, `-webkit-tap-highlight-color`.** Without it a tablet's browser flashes on every tap, and no standard property removes the flash.
- **A logo is a PNG, a JPEG, an SVG, a GIF or a WebP, and a background can be a WebP too.** Owner decisions (2026-12-30): the files an Administrator has of a logo or a photograph, the format that websites serve among them. The standard library reads no WebP, so the kiosk reads a WebP's dimensions from its header itself, about twenty lines, and no module is added. A WebP background has a photograph's size limit, also when it is animated.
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

### Left out

- **A live preview of a palette.** The server computes the theme from three colors, and a preview would need a second implementation of that computation, in script.
- **AVIF, the organization's logo on the staff pages, cropping or dimming a background, the media files in a backup.** The dimensions of an AVIF are inside its container, which the kiosk would need a parser for.
