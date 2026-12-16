# Belvedere

Belvedere is a visitor check-in kiosk: one static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log.

## Documents

**The design is `docs/DESIGN.md`. Read it before any change.** It describes the complete current design. Requirements marked **must** are binding.

- `docs/DECISIONS.md` records the reasons for the design, the accepted trade-offs, what was left out, what the lab cannot test, and what remains to be settled before production.
- `README.md` contains the setup.
- `deploy/README.md` is the operator reference.

## Rules for every change

- **Simplicity first.** Use one mechanism per job, and the smallest mechanism that does the job. Before adding a table, route, setting, script or job, look for a way to do it with what already exists.
- **The check.** Run `scripts/lab/check` before any commit that changes code. Run `scripts/lab/e2e` before any commit that changes `deploy/`. After every commit, run `scripts/lab/show`: it leaves one kiosk running that build at a stable address and prints the address.
- **Releases.** Only `scripts/release.sh` creates a release tag. Every release has a release page on GitHub with its section of the changelog, and the script creates that page.
- **Setup and upgrade come first.** Every installation depends on the setup commands in the main page (`README.md`) and on the update run. Prove a change to either one with the end-to-end run before committing it. Keep the main page, `deploy/README.md` and the comments in the scripts consistent with each other.
- **The documents are clean statements, never a history.** Write a design change into the guide where it belongs, as if it had always been there. Write its reason into `docs/DECISIONS.md` in the same way.
- **A must is never weakened without an entry in `docs/DECISIONS.md`.** A change to a route, a setting, a limit or the dependency budget needs an entry too.
- **The dependency budget** is the standard library plus exactly six direct modules: `modernc.org/sqlite`, `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `rsc.io/qr`, `github.com/go-ldap/ldap/v3`, `software.sslmate.com/src/go-pkcs12`. The frontend has no dependencies.
- **Verify upstream.** Where the guide says **verify**, check the upstream project. If upstream cannot do what the guide requires, stop and raise the issue.
- **Nothing private is committed.** The repository is public. None of the following goes into a file, a commit message, a tag or a commit's author: the name of a person or an organization; a real host name, domain, address, site or tenant; a visitor's data; a database file; a key or a secret; anything about the lab (`.env.lab`, `.lab/`). Examples use `example.com`, the documentation address ranges and made-up sites. A person who made a decision is "the owner" or "an Administrator".
- **Commit identity.** Commits and tags are made under the repository's handle with its GitHub noreply address. The repository's own git config sets both. Check `git config user.name` and `user.email` before the first commit on a new clone.
- **No em dashes or en dashes anywhere:** code, comments, templates, guest-facing text, documentation, commit messages.
- **Migrations only add.** A migration never renames, drops or changes the type of anything in the schema.
- **The lab only.** The test harness touches only containers on the lab host that carry its tag and have a VMID inside its range. A production Proxmox host is never a target.
- **Lab containers are created only by `lab_make`.** `lab_create` calls `lab_make` and waits for it. `lab_make` gives the container a MAC address derived from its VMID (`lab_mac`). The DHCP client of the lab template requests its lease by that MAC address alone, so a container that is created again under the same VMID receives the lease of the previous container.

## Repository

- GitHub: `https://github.com/agentoranger/belvedere`, branch `main`. Add files by path, never all files at once.
- Every text file uses LF line endings (`.gitattributes`, `.editorconfig`). `vendor/` is committed.
- The workstation has git, a POSIX shell, SSH and curl, but no Go. All builds and tests run in the lab.
