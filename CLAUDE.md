# Belvedere

Belvedere, a visitor check-in kiosk: one static Go binary behind Caddy on an unprivileged Alpine LXC, with SQLite and a tamper-evident, append-only visit log.

**The design is `docs/DESIGN.md`. Read it before any change.** It states the whole current design, and requirements marked **must** are binding. `docs/DECISIONS.md` keeps the reasons, the accepted trade-offs, what was left out, what the lab cannot show and what is to settle before production. `README.md` has the setup, and `deploy/README.md` is the operator's reference.

## Rules for every change

- **Simplicity first.** One mechanism per job, the smallest that does it. Before adding a table, route, setting, script or job, look for a way to do it with what exists.
- **The check.** Run `scripts/lab/check` before any commit that changes code, and `scripts/lab/e2e` before any commit that changes `deploy/`. After every commit, run `scripts/lab/show`: it leaves one kiosk running that build, at an address that stays, and says where. Only `scripts/release.sh` makes a release tag, and every release has its page on GitHub with its section of the changelog, which the script makes.
- **Setup and upgrade come first.** Every installation depends on the setup commands of the main page and on the update run. A change to either is proven by the end-to-end run before it is committed, and the main page, `deploy/README.md` and the scripts' own comments say the same thing.
- **The documents are clean statements, never a history.** A change to the design is written into the guide where it belongs, as if it had always been there, and its reason into `docs/DECISIONS.md` in the same way.
- **A must is never weakened without an entry in `docs/DECISIONS.md`.** The same holds for a route, a setting, a limit and the dependency budget: the standard library plus exactly six direct modules, `modernc.org/sqlite`, `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`, `rsc.io/qr`, `github.com/go-ldap/ldap/v3`, `software.sslmate.com/src/go-pkcs12`. The frontend has none. Where the guide says **verify**, check upstream. Where upstream cannot do what the guide requires, stop and raise it.
- **Nothing private is committed.** The repository is public. No name of a person or an organization and no real host name, domain, address, site or tenant goes into a file, a commit message, a tag or a commit's author, and neither does a visitor's data, a database file, a key, a secret or anything about the lab (`.env.lab`, `.lab/`). Examples use `example.com`, the documentation address ranges and made-up sites. Whoever decided something is "the owner" or "an Administrator". Commits and tags are made as the repository's handle with its GitHub noreply address, which this repository's own git config sets: check `git config user.name` and `user.email` before the first commit on a new clone.
- **No em dashes or en dashes anywhere:** code, comments, templates, guest-facing text, documentation, commit messages.
- **Migrations only add.** Nothing in the schema is renamed, dropped or retyped.
- **The lab only.** The harness touches containers that carry its tag inside its VMID range on the lab host, and nothing else. A production Proxmox host is never a target. A lab container is made by `lab_make`, which `lab_create` waits for, and in no other way: it gives the container the MAC address of its VMID (`lab_mac`), and the lab template's DHCP client asks for its lease by that address alone, so that one made again takes the lease of the one before it.

## Repository

- GitHub: `https://github.com/agentoranger/belvedere`, branch `main`. Add files by path, never everything at once.
- Every text file is LF (`.gitattributes`, `.editorconfig`). `vendor/` is committed.
- The workstation has git and a POSIX shell and no Go: everything is built and tested in the lab.
