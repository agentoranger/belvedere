# Belvedere

Belvedere is a visitor check-in kiosk: one static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log. The kiosk builds both programs itself.

## Documents

- `docs/design/` is the complete current design, one file per subject; requirements marked **must** are binding. Before a change, read `docs/design/README.md` (the rules for every change and the list of files) and the file of the change's subject, no other.
- Each file gives its requirements first and, under "Decisions", the reasons, trade-offs, what was left out and what the lab cannot test. Before changing something that looks odd, read the entries on its subject: it was probably decided.
- `README.md` is the setup, `deploy/README.md` the operator reference, `docs/MICROSOFT365.md` the tenant setup.
- `CHANGELOG.md` is published history: read only its first section, and only when writing the next release's.

## The working loop

The workstation has git, a POSIX shell, SSH and curl, but no Go. Builds and tests run in the lab, from the repository's folder:

| Command | What it does | Takes | When |
|---|---|---|---|
| `sh scripts/lab/go test ./internal/visit` | Runs one Go command in the builder; `go fmt` and `go mod tidy` copy changed files back | Seconds | While working |
| `sh scripts/lab/run 'COMMAND'` | Runs one shell command in the builder and copies nothing back | Seconds | To look at something in the builder |
| `sh scripts/lab/check` | The whole quality gate (`scripts/check.sh`), in the Debian builder with the Go release that `go.mod` names | About a minute | Before any commit that changes code |
| `sh scripts/lab/mutate -since COMMIT` | Plants faults in the lines changed since a commit and lists those no test notices | Under a minute | After a change that adds logic |
| `sh scripts/lab/bench -bench REGEX` | Compares benchmarks with HEAD (or `-base REV`), three alternating runs each, of the store or another package (`-pkg`); keeps no baseline | Minutes; about eight for every store benchmark | After a change made for speed: keep it only where the comparison shows a gain |
| `sh scripts/lab/e2e` | The end-to-end run, in fresh Alpine containers | About 10 minutes | Before any commit that changes `deploy/`, `internal/caddy`, `internal/apply`, `internal/system/policy.go`, the lab driver or the run itself, and after a change to page text or markup that `scripts/lab/driver` or `scripts/lab/e2e` reads |
| `sh scripts/lab/advisories` | Scans the whole stack for published advisories and brings the assessment in `SECURITY.md` up to date | About half a minute | At the start of every session |
| `sh scripts/lab/show` | Keeps one kiosk running the working tree's build at a stable address, updated by its own update run, and prints the address; `--new` replaces the kiosk | About 1 minute; about 5 when it builds Caddy | Once, after the last commit of a round of work, and whenever the owner asks to look at something |
| `sh scripts/lab/reap` | Destroys harness containers older than 24 hours; with `--all`, all of them and the lab's templates, which the next command makes again | Seconds | When the lab is to be rebuilt |

- **Page text is pinned by the handler and browser tests**, which run in the check. Owner decisions (2026-12-18, 2026-12-28): the end-to-end run judges an action by its status and by which notice slot holds the notice (`TestLayoutMarksResultsAsTheLabDriverReadsThem` pins that markup), and reads page text only where the text is the real kiosk's own result: the root job's verdicts, the steps of a certificate order, the update console, the chain head, codes and keys, and what the lab's stand-ins answered. A change of wording needs no end-to-end run unless `scripts/lab/driver` (`main.go`, `browser.go`) or `scripts/lab/e2e` reads the old text: search them first.
- **Test thoroughly, without needless time.** Owner decision (2026-12-19): no cap on reruns. A failure is fixed and its test run again as often as it takes; a comparison is three alternating runs of each side, once; a suite is never rerun only to confirm a pass.
- **The lab commands take turns**, and each copies the working tree to the builder. Do not edit files during a check or an end-to-end run: `scripts/release.sh` accepts a run that passed on the same files within a day, before or after their commit, and a tree that changed during the run gets no record.
- **One end-to-end run per change.** What `go test`, the check or a look in the builder can show is not tried with the end-to-end run.

## Rules for every change

- **Simplicity first.** One mechanism per job, the smallest that does it. Before adding a table, route, setting, script or job, look for a way with what exists. What several pages or kinds do alike is one shared function.
- **Limits stay.** The performance requirements and the scripts' line budgets are never raised, removed or worked around (no packed lines, no dropped comments). Make the code fit.
- **Setup and upgrade come first.** Every installation depends on the setup commands in `README.md` and on the update run: prove a change to either with the end-to-end run before committing. Keep `README.md`, `deploy/README.md` and the scripts' comments consistent.
- **Releases.** Only `scripts/release.sh` creates a release tag and its GitHub release page, from the changelog section.
- **Documents are current statements, never history.** Write a design change into the file of its subject under `docs/design/`, as if it had always been so, and its reason under that file's "Decisions" the same way. Do not restate in one file what another states: name the file.
- **A decision is one entry:** the decision in bold, the reason in one or two sentences. A change to a decided subject rewrites its entry. A must is never weakened, and a route, setting, limit or the dependency budget never changed, without an entry.
- **Comments say why:** an invariant, what breaks otherwise, what the other side requires. Not what the code does, what it once did, or who asked. Every exported identifier has a doc comment of one or two sentences.
- **Plain, conventional English** in documents, comments, commit messages and everything a user reads; user-facing text also follows "Staff pages, how they are written" in `docs/design/frontend.md`. No em dashes or en dashes anywhere; the check searches for them.
- **Everything stays at its newest release.** Owner decision (2026-12-22), with no waiting time and no exception. Run the check at the start of every session. When it reports a module behind, update at once: `sh scripts/lab/go get -u ./... tool`, then `sh scripts/lab/go mod tidy`; commit and push the update without asking. It is no release: a kiosk takes the newest modules by itself. When Alpine ships the next Go line, move `go.mod` and the code to it the same way.
- **Every advisory is assessed.** Owner decision (2026-12-24). At the start of every session run `sh scripts/lab/advisories`. For each advisory under investigation, read it and the code it concerns, record in `security/assessments.json` whether it applies to a kiosk as this repository sets it up, with the detection level it was found at, and run the command again; look again at each for which the command prints a reason and at each recorded as affected, and record the latter as fixed once the scan and the advisory agree that it is. Commit and push the changed files without asking, and tell the owner. It gates nothing and is no release.
- **Security reports and release pages are written for enterprise administrators and security professionals.** Owner decision (2026-12-24). Use the conventional terms of `SECURITY.md` ("Terminology"), VEX statuses and neutral, concise sentences; claim nothing absolute without evidence. An administrator must see within ten seconds whether a release needs an action. A changelog section has a one-sentence summary, the line "Database migration", then "What's new", "Changes" and, where a step is needed, "Required actions"; what concerns a vulnerability is generated from the dataset and never written into it.
- **The dependency budget** is the standard library plus exactly six direct modules: `modernc.org/sqlite`, `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `rsc.io/qr`, `github.com/go-ldap/ldap/v3`, `software.sslmate.com/src/go-pkcs12`. The frontend has no dependencies.
- **Verify upstream.** Where the design says **verify**, check the upstream project; if it cannot do what the design requires, stop and raise it.
- **Migrations only add.** A migration never renames, drops or changes the type of anything in the schema.
- **Nothing private is committed.** The repository is public. No name of a person or organization; no real host name, domain, address, site or tenant; no visitor data, database file, key or secret; nothing about the lab (`.env.lab`, `.lab/`). Examples use `example.com`, the documentation address ranges and made-up sites. The check searches only for private keys and access tokens. A person who decided is "the owner" or "an Administrator".
- **Commits.** Made under the repository's handle and GitHub noreply address, which its git config sets (check `git config user.name` and `user.email` on a new clone). One subject per commit; the subject reads "Area: change" in at most 72 characters. Add files by path, never all at once.
- **The lab only.** The harness touches only lab-host containers that carry its tag and have a VMID in its range; a production Proxmox host is never a target. Lab containers are created only by `lab_make`, which gives each a MAC address derived from its VMID (`lab_mac`), so a container created again under the same VMID gets the same DHCP lease.

## Repository

- GitHub: `https://github.com/agentoranger/belvedere`, branch `main`.
- Every text file uses LF line endings (`.gitattributes`, `.editorconfig`). The repository holds no copy of its modules.
