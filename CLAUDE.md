# Belvedere

Belvedere is a visitor check-in kiosk: one static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log.

## Documents

- `docs/DESIGN.md` is the complete current design. Requirements marked **must** are binding. Before a change, read its map, "What to read for a change", and the sections the map names for that kind of change. The whole guide is long; the map exists so that a change does not need all of it.
- `docs/DECISIONS.md` records the reasons for the design, the accepted trade-offs, what was left out, what the lab cannot test, and what remains to be settled before production. Before changing something that looks odd, read the entries on its subject: it was probably decided.
- `README.md` contains the setup. `deploy/README.md` is the operator reference. `docs/MICROSOFT365.md` is the tenant setup.

## The working loop

The workstation has git, a POSIX shell, SSH and curl, but no Go. Builds and tests run in the lab, from the repository's folder:

| Command | What it does | Takes | When |
|---|---|---|---|
| `sh scripts/lab/go test ./internal/visit` | Runs one Go command in the builder. `go fmt` and `go mod vendor` copy the files they change back. | Seconds | While working |
| `sh scripts/lab/check` | The whole quality gate (`scripts/check.sh`) | About a minute | Before any commit that changes code |
| `sh scripts/lab/mutate -since COMMIT` | Plants faults in the lines changed since a commit and lists those no test notices | Under a minute | After a change that adds logic |
| `sh scripts/lab/bench -bench REGEX` | Compares the store's benchmarks with HEAD (or `-base REV`), three alternating runs each, of the store or another package (`-pkg`) | Minutes; about eight for every store benchmark | After a change made for speed: keep it only where the comparison shows a gain |
| `sh scripts/lab/e2e` | The end-to-end run on new kiosks | About 6.5 minutes | Before any commit that changes `deploy/`, the lab driver or the run itself, and after a change to page text or markup that `scripts/lab/driver` or `scripts/lab/e2e` reads |
| `sh scripts/lab/show` | Leaves one kiosk running the build at a stable address and prints the address | About 1 minute | After every commit |

- **The words of a notice are pinned in the handler tests and the browser tests,** which run in the check. Owner decision (2026-12-18): the end-to-end run judges an action by its status and by which notice slot holds the notice (`TestLayoutMarksResultsAsTheLabDriverReadsThem` pins that markup), and reads text only where the text is the result: counts, a name, a refusal's reason, a value read back. A change of wording in a notice needs no end-to-end run. Other page text is still read by `scripts/lab/driver` (`main.go` and `browser.go`), `scripts/lab/e2e`, `internal/admin/browser_test.go` and `internal/kiosk/browser_test.go`, and only the end-to-end run executes the first two: after changing such text, search these files for the old text before the run, not after it fails.
- **Test thoroughly and accurately, without needless time.** Owner decision (2026-12-19), which lifted the earlier cap of three runs: "Extend or remove the limit so the count no longer gates progress. The limit was created to avoid hour long loops of testing, we should test thourghly and accuratly, but not with unessesary time overahead." A failure is fixed and its test run again as often as it takes; a comparison is three alternating runs of each side, once; a suite is never run again only to confirm a pass. Release time counts as much as the result.
- **The lab commands take turns**, and each copies the working tree to the builder. Do not edit files while a check or an end-to-end run is going: `scripts/release.sh` accepts a run that passed on the same clean commit within a day, and a tree that changed during the run gets no record.
- **One end-to-end run per change.** What `go test`, the check or a look in the builder can show is not tried with the end-to-end run.

## Rules for every change

- **Simplicity first.** Use one mechanism per job, and the smallest mechanism that does the job. Before adding a table, route, setting, script or job, look for a way to do it with what already exists. What several pages or kinds do alike is one shared function, not a variant for each.
- **Limits stay.** The performance requirements and the line budgets of the scripts are never raised, removed or worked around to fit a change (no packed lines, no dropped comments). Make the code fit.
- **Releases.** Only `scripts/release.sh` creates a release tag. Every release has a release page on GitHub with its section of the changelog, and the script creates that page.
- **Setup and upgrade come first.** Every installation depends on the setup commands in the main page (`README.md`) and on the update run. Prove a change to either one with the end-to-end run before committing it. Keep the main page, `deploy/README.md` and the comments in the scripts consistent with each other.
- **The documents are clean statements, never a history.** Write a design change into the guide where it belongs, as if it had always been there. Write its reason into `docs/DECISIONS.md` in the same way.
- **A decision is one entry.** An entry states the decision in bold and its reason in one to three sentences. A change to a decided subject rewrites its entry; it does not add a second one beside it.
- **A must is never weakened without an entry in `docs/DECISIONS.md`.** A change to a route, a setting, a limit or the dependency budget needs an entry too.
- **Comments say why.** A comment gives a reason the code cannot show: an invariant, what breaks otherwise, what the other side requires. It does not repeat the code, tell what the code once did, or name who asked. Every exported identifier has a doc comment of one or two sentences.
- **Plain, conventional English** in documents, comments, commit messages and everything a user reads. Text a user reads also follows "Staff pages, how they are written" in the design guide.
- **The dependency budget** is the standard library plus exactly six direct modules: `modernc.org/sqlite`, `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `rsc.io/qr`, `github.com/go-ldap/ldap/v3`, `software.sslmate.com/src/go-pkcs12`. The frontend has no dependencies.
- **Verify upstream.** Where the guide says **verify**, check the upstream project. If upstream cannot do what the guide requires, stop and raise the issue.
- **Nothing private is committed.** The repository is public. None of the following goes into a file, a commit message, a tag or a commit's author: the name of a person or an organization; a real host name, domain, address, site or tenant; a visitor's data; a database file; a key or a secret; anything about the lab (`.env.lab`, `.lab/`). Examples use `example.com`, the documentation address ranges and made-up sites. A person who made a decision is "the owner" or "an Administrator".
- **Commit identity.** Commits and tags are made under the repository's handle with its GitHub noreply address. The repository's own git config sets both. Check `git config user.name` and `user.email` before the first commit on a new clone.
- **Commits.** One subject per commit. The subject line reads "Area: change" in at most 72 characters. Add files by path, never all files at once.
- **No em dashes or en dashes anywhere:** code, comments, templates, guest-facing text, documentation, commit messages. The check searches for them.
- **Migrations only add.** A migration never renames, drops or changes the type of anything in the schema.
- **The lab only.** The test harness touches only containers on the lab host that carry its tag and have a VMID inside its range. A production Proxmox host is never a target.
- **Lab containers are created only by `lab_make`.** `lab_create` calls `lab_make` and waits for it. `lab_make` gives the container a MAC address derived from its VMID (`lab_mac`). The DHCP client of the lab template requests its lease by that MAC address alone, so a container that is created again under the same VMID receives the lease of the previous container.

## Repository

- GitHub: `https://github.com/agentoranger/belvedere`, branch `main`.
- Every text file uses LF line endings (`.gitattributes`, `.editorconfig`). `vendor/` is committed.
