# Belvedere: design

## Mission statement

Every guest who walks through the door is welcomed in under a minute, is shown plainly what they are asked to keep confidential, and can trust that their information is handled with care.

The organization gets a tamper-evident record of who visited, when, who hosted them, and exactly what they agreed to.

The system is small enough for one person to understand completely, and it keeps itself current and secure without hands-on maintenance.

## How to use these documents

Requirements marked **must** are binding; a heading marked so binds everything below it. Where it says **verify**, check the mechanism against current upstream documentation or source before relying on it; if upstream cannot do what a requirement asks, stop and raise the conflict instead of working around it.

Every change reads this file and the file of its subject. Each subject's file states its requirements first and, under "Decisions", the reasons for them: the option chosen over the alternative, what each choice costs, what was left out and what the lab cannot show.

| File | Subject |
| --- | --- |
| `frontend.md` | Both pages' HTML, CSS and scripts, the theme, and the staff pages |
| `guest.md` | The guest's flow on the tablet, expected guests, and what a tablet is trusted with |
| `record.md` | The event log, its chain and what Verify proves |
| `staff-access.md` | Roles, sessions, the local accounts, Entra ID and Active Directory sign-in, the second factor |
| `microsoft-365.md` | The app registration that sign-in, Teams and the visitor log share |
| `notifications.md` | Email and Teams: delivery, the messages, whom an arrival is for |
| `auditing.md` | Log forwarding to a syslog collector and the SharePoint visitor log |
| `web-server.md` | The network, the headers, the container, the root job, Caddy, TLS, FIPS 140-3 mode and Let's Encrypt |
| `backups.md` | Snapshots, their destinations, restore and reset |
| `updates.md` | What a kiosk is built from, the nightly update run and its rollback |
| `releases.md` | The release script, the release page and the security advisories |
| `interface.md` | Every route, setting and limit, and the appearance settings |
| `operations.md` | Provisioning, logging, retention, alerts, and what an organization settles before production |
| `performance.md` | The time and size budgets |
| `lab.md` | The lab harness, the check and the end-to-end run |

A change to a route, a setting or a limit also reads `interface.md`; a change to a page also reads `frontend.md`.

The documents record what the code cannot express: purpose, boundaries, choices and invariants. They do not repeat what the code states and a test enforces: the schema is in `migrations/`, the staff routes are one table in `internal/admin`, the packages and their allowed imports are one table in `cmd/visitor/rules_test.go`, the update run's steps are in its script, and each package states its purpose in its package comment.

`README.md` at the root covers setup, `deploy/README.md` is the operator's reference, and `CLAUDE.md` holds the rules for every change.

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

Dependency budget (**must**): the Go service uses the standard library plus exactly six direct third-party modules: `modernc.org/sqlite` (pure-Go SQLite), `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2` (OpenID Connect), `github.com/go-ldap/ldap/v3` (LDAP), `rsc.io/qr` (the two-factor QR code), and `software.sslmate.com/src/go-pkcs12` (PFX certificates). Transitive dependencies come with them; the tools named in `go.mod` do not count. The frontend contains no third-party code. A new dependency requires an entry under "The dependency budget" below first. `cmd/visitor/rules_test.go` enforces the budget.

## Architecture

A tablet in kiosk mode loads a web app from one unprivileged Alpine LXC container. Caddy terminates TLS and proxies to a single Go binary, which holds all application logic and owns a SQLite database. The tablet's browser stores only its enrollment (a cookie and a key), no part of the record. Each tablet is enrolled to one site, and every record carries that site's code.

| Component | Choice | Notes |
| --- | --- | --- |
| Tablet | Android, locked to one URL in a kiosk browser | Managed by MDM. No app code on the device. |
| Container | Unprivileged Alpine LXC on a Proxmox host | 2 vCPU, 1 GB RAM and a disk of 8 GB, sized for the builds inside it (`updates.md`). |
| TLS and proxy | Caddy, built on the kiosk from its module | Upstream's standard build without plugins, with the newest modules and a validated cryptographic module. Listens on 443 and redirects 80. |
| Service | One static Go binary, `CGO_ENABLED=0`, assets embedded | A non-root user under OpenRC's `supervise-daemon`, on a Unix socket only Caddy can access. |
| Database | SQLite, WAL mode, `STRICT` tables | One file. |
| Kiosk frontend | Hand-written HTML, CSS and JavaScript | Rendered with `html/template`. No framework, bundler, CDN or web font. |
| Staff frontend | Same binary, route tree `/admin` | Two roles and three sign-in sources. |

## Service rules (**must**)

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

Done means demonstrated (**must**): a requirement in these documents is met only when a test or a step of the end-to-end run demonstrates it, not when its code exists. Tests are named for what they prove, and run against the real component, or a test server that speaks its protocol, wherever it fits: a real SQLite file, headless Chromium for the two page scripts and Firefox besides for the staff pages', the root job in a container simulated with folders. These must stay proven:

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

What no lab can demonstrate is listed under "What the lab cannot show" in the file of its subject, and what an organization settles before production under "Before production" in `operations.md`. The code waits for none of them.

## Decisions

Any change to a **must**, to a route, a setting or a limit, or to the dependency budget gets an entry under "Decisions" in the file of its subject. Only current decisions are kept: a change to a decided subject rewrites its entry, and an entry that no longer applies is removed.

An entry is the decision in bold, in one sentence, then its reason in one or two sentences: the alternative rejected and what it would have cost. An entry does not restate the requirements or the code and tells no history. A decision that is the only reasonable choice gets no entry. "Owner decision" marks a decision that only the owner changes.

- **The guide states only what the code cannot state for itself.** It is read before every change, so its length is paid each time, and each second statement of a fact is one more to keep accurate by hand.
- **The guide lists the kinds of proof that must stay, not each case of them.** The cases are the tests, each named for what it proves. Removing a kind requires an entry here; adding or removing a case within a kind does not.

### The dependency budget

Each direct module costs less than the code it replaces:

- **`modernc.org/sqlite`:** SQLite without cgo keeps the binary static, at the cost of a large module.
- **`github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`:** token validation must not be hand-rolled.
- **`github.com/go-ldap/ldap/v3`:** a hand-written LDAP wire format is the greater risk.
- **`rsc.io/qr`:** a QR encoder is not worth writing by hand, and this one has no dependencies.
- **`software.sslmate.com/src/go-pkcs12`:** the standard library cannot read PKCS #12, and the frozen `x/crypto/pkcs12` reads only the old ciphers, while Windows and OpenSSL write AES.

**The backup's SSH and SMB transports and the ACME client are system programs, not modules.** Writing the transports in Go would cost two more modules; lego is an Alpine package.
