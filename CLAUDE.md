# Belvedere

Belvedere is a visitor check-in kiosk: one static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log. The kiosk builds both programs itself.

## Documents

- `docs/DESIGN.md` is the complete current design; requirements marked **must** are binding. Before a change, read its map, "What to read for a change", and only the sections it names.
- `docs/DECISIONS.md` gives the reasons, trade-offs, what was left out, what the lab cannot test, and what remains before production. Before changing something that looks odd, read the entries on its subject: it was probably decided.
- `README.md` is the setup, `deploy/README.md` the operator reference, `docs/MICROSOFT365.md` the tenant setup.
- `CHANGELOG.md` is published history: read only its first section, and only when writing the next release's.

## The working loop

The workstation has git, a POSIX shell, SSH and curl, but no Go. Builds and tests run in the lab, from the repository's folder:

| Command | What it does | Takes | When |
|---|---|---|---|
| `sh scripts/lab/go test ./internal/visit` | Runs one Go command in the builder; `go fmt` and `go mod tidy` copy changed files back | Seconds | While working |
| `sh scripts/lab/check` | The whole quality gate (`scripts/check.sh`) | About a minute | Before any commit that changes code |
| `sh scripts/lab/mutate -since COMMIT` | Plants faults in the lines changed since a commit and lists those no test notices | Under a minute | After a change that adds logic |
| `sh scripts/lab/bench -bench REGEX` | Compares benchmarks with HEAD (or `-base REV`), three alternating runs each, of the store or another package (`-pkg`) | Minutes; about eight for every store benchmark | After a change made for speed: keep it only where the comparison shows a gain |
| `sh scripts/lab/e2e` | The end-to-end run on new kiosks | About 10 minutes | Before any commit that changes `deploy/`, `internal/caddy`, `internal/apply`, `internal/system/policy.go`, the lab driver or the run itself, and after a change to page text or markup that `scripts/lab/driver` or `scripts/lab/e2e` reads |
| `sh scripts/lab/advisories` | Scans the whole stack for published advisories and brings the assessment in `SECURITY.md` up to date | About half a minute | At the start of every session |
| `sh scripts/lab/show` | Leaves one kiosk running the build at a stable address and prints it | About 1 minute; about 5 when it builds Caddy | After every commit |

- **Notice wording is pinned by the handler and browser tests**, which run in the check. Owner decision (2026-12-18): the end-to-end run judges an action by its status and by which notice slot holds the notice (`TestLayoutMarksResultsAsTheLabDriverReadsThem` pins that markup), and reads text only where the text is the result. A change of notice wording needs no end-to-end run. Other page text is read by `scripts/lab/driver` (`main.go`, `browser.go`), `scripts/lab/e2e`, `internal/admin/browser_test.go` and `internal/kiosk/browser_test.go`: after changing such text, search these files for the old text before the run.
- **Test thoroughly, without needless time.** Owner decision (2026-12-19): no cap on reruns. A failure is fixed and its test run again as often as it takes; a comparison is three alternating runs of each side, once; a suite is never rerun only to confirm a pass.
- **The lab commands take turns**, and each copies the working tree to the builder. Do not edit files during a check or an end-to-end run: `scripts/release.sh` accepts a run that passed on the same files within a day, before or after their commit, and a tree that changed during the run gets no record.
- **One end-to-end run per change.** What `go test`, the check or a look in the builder can show is not tried with the end-to-end run.

## Rules for every change

- **Simplicity first.** One mechanism per job, the smallest that does it. Before adding a table, route, setting, script or job, look for a way with what exists. What several pages or kinds do alike is one shared function.
- **Limits stay.** The performance requirements and the scripts' line budgets are never raised, removed or worked around (no packed lines, no dropped comments). Make the code fit.
- **Setup and upgrade come first.** Every installation depends on the setup commands in `README.md` and on the update run: prove a change to either with the end-to-end run before committing. Keep `README.md`, `deploy/README.md` and the scripts' comments consistent.
- **Releases.** Only `scripts/release.sh` creates a release tag and its GitHub release page, from the changelog section.
- **Documents are current statements, never history.** Write a design change into the guide where it belongs, as if it had always been so, and its reason into `docs/DECISIONS.md` the same way. Do not restate in one document what another states.
- **A decision is one entry:** the decision in bold, the reason in one or two sentences. A change to a decided subject rewrites its entry. A must is never weakened, and a route, setting, limit or the dependency budget never changed, without an entry.
- **Comments say why:** an invariant, what breaks otherwise, what the other side requires. Not what the code does, what it once did, or who asked. Every exported identifier has a doc comment of one or two sentences.
- **Plain, conventional English** in documents, comments, commit messages and everything a user reads; user-facing text also follows "Staff pages, how they are written" in the design guide. No em dashes or en dashes anywhere; the check searches for them.
- **Everything stays at its newest release.** Owner decision (2026-12-22), with no waiting time and no exception. Run the check at the start of every session. When it reports a module behind, update at once: `sh scripts/lab/go get -u ./... tool`, then `sh scripts/lab/go mod tidy`; commit and push the update without asking. It is no release: a kiosk takes the newest modules by itself. When Alpine ships the next Go line, move `go.mod` and the code to it the same way.
- **Every advisory is assessed.** Owner decision (2026-12-24). At the start of every session run `sh scripts/lab/advisories`. For each advisory under investigation, read it and the code it concerns, record in `security/assessments.json` whether it applies to a kiosk as this repository sets it up, with the detection level it was found at, and run the command again; look again at each for which the command prints a reason and at each recorded as affected, and record the latter as fixed once the scan and the advisory agree that it is. Commit and push the changed files without asking, and tell the owner. It gates nothing and is no release.
- **Security reports and release pages are written for enterprise administrators and security professionals.** Owner decision (2026-12-24). Use the conventional terms of `SECURITY.md` ("Terminology"), VEX statuses and neutral, concise sentences; claim nothing absolute without evidence. An administrator must see within ten seconds whether a release needs an action. A changelog section has a one-sentence summary, the line "Database migration", then "What's new", "Changes" and, where a step is needed, "Required actions"; what concerns a vulnerability is generated from the dataset and never written into it.
- **The dependency budget** is the standard library plus exactly six direct modules: `modernc.org/sqlite`, `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `rsc.io/qr`, `github.com/go-ldap/ldap/v3`, `software.sslmate.com/src/go-pkcs12`. The frontend has no dependencies.
- **Verify upstream.** Where the guide says **verify**, check the upstream project; if it cannot do what the guide requires, stop and raise it.
- **Migrations only add.** A migration never renames, drops or changes the type of anything in the schema.
- **Nothing private is committed.** The repository is public. No name of a person or organization; no real host name, domain, address, site or tenant; no visitor data, database file, key or secret; nothing about the lab (`.env.lab`, `.lab/`). Examples use `example.com`, the documentation address ranges and made-up sites. The check searches only for private keys and access tokens. A person who decided is "the owner" or "an Administrator".
- **Commits.** Made under the repository's handle and GitHub noreply address, which its git config sets (check `git config user.name` and `user.email` on a new clone). One subject per commit; the subject reads "Area: change" in at most 72 characters. Add files by path, never all at once.
- **The lab only.** The harness touches only lab-host containers that carry its tag and have a VMID in its range; a production Proxmox host is never a target. Lab containers are created only by `lab_make`, which gives each a MAC address derived from its VMID (`lab_mac`), so a container created again under the same VMID gets the same DHCP lease.

## Repository

- GitHub: `https://github.com/agentoranger/belvedere`, branch `main`.
- Every text file uses LF line endings (`.gitattributes`, `.editorconfig`). The repository holds no copy of its modules.
