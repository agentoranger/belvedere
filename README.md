<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/static/belvedere-logo-dark.svg">
  <img src="web/static/belvedere-logo-light.svg" alt="Belvedere" width="378">
</picture>

Self-hosted guest management.<br>
*At your service.*

A visitor check-in kiosk for a lobby tablet. A guest signs in, reads and accepts the NDA, and checks out with two taps. Staff look up, export and manage visits in a browser.

One static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit record. The container keeps itself current: it builds each new release from this repository and goes back to the one before when the new one does not answer healthy.

## Set up a kiosk

You need a Proxmox host and a network from which the container reaches Alpine's package mirrors and `github.com` over HTTPS. Nothing else: no key, no certificate, no settings file.

**1. Create the container** on the Proxmox host, from the newest Alpine template it offers:

```sh
pct create <id> <storage>:vztmpl/<alpine template> --hostname visitor \
  --unprivileged 1 --features nesting=0 --cores 2 --memory 1024 --swap 0 \
  --rootfs <storage>:4 --net0 name=eth0,bridge=vmbr0,ip=dhcp --onboot 1
pct start <id>
pct enter <id>
```

**2. In the container**, as root:

```sh
apk update && apk add git
git clone https://github.com/agentoranger/belvedere.git /root/belvedere
sh /root/belvedere/deploy/provision/provision.sh
rm -rf /root/belvedere
```

The script installs what the kiosk needs, builds the newest release and starts it. It takes a few minutes, nearly all of it the build, and ends with the outcome of its first update run. Running it again changes nothing.

**3. Sign in** at `https://<the container's name or address>/admin/` as `admin` with the password `password`. The browser warns once: the container made its own certificate. Then, in this order:

1. Choose a password of your own. Nothing else is reachable until you have.
2. Take the second factor the account page offers.
3. **Sites**: add each site with its time zone. **Settings**: the organization's name, the public address, the retention period.
4. **TLS Certificate**: import your own, or let the page generate the CSR for your authority.
5. **Agreements**: publish the text guests agree to.
6. **Kiosks**: make a one-time code and type it into each tablet's browser at `https://<the kiosk's address>/`.
7. **Backups**: they are off until you choose a destination, and every page says so.

The Dashboard lists the steps that are still open. [deploy/README.md](deploy/README.md) is the operator's reference: what can be brought along for an installation that is complete before anyone signs in, where everything is, and what to do when a release failed, when nobody can sign in, and when a kiosk has to be rebuilt.

## Updates

A release is a version tag on `main`. Each kiosk looks for one every day after 02:00, or when an Administrator presses **Update now** on the Updates page, which also sets the days and the hour. A run upgrades the container's packages, builds the highest new tag from the vendored source, switches to it, and asks it for its health. A release that does not answer healthy is switched back and not tried again. Nothing about an update needs a person.

A kiosk follows the repository it was cloned from. To run your own copy, clone that copy in step 2. For a private copy, see "A private repository" in [deploy/README.md](deploy/README.md).

## Development

The workstation needs only git, a POSIX shell, SSH and curl. Everything is built and tested in a lab, on a Proxmox host named in a `.env.lab` file that is never committed.

| Command | What it does |
| --- | --- |
| `sh scripts/lab/check` | The quality gate: formatting, the linters, every test with the race detector, both pages' scripts in a headless browser, the handler time budget, govulncheck, a release build. About a minute. |
| `sh scripts/lab/e2e` | The whole deployment in fresh containers, from setup to a rebuild from a snapshot, as the design's "Lab test harness" describes. About seven minutes. |
| `sh scripts/lab/show` | Leaves one kiosk running with the working tree's build and prints its address. |
| `sh scripts/release.sh vX.Y.Z` | Refuses unless [CHANGELOG.md](CHANGELOG.md) begins with the release's section, runs the first two, then tags the commit and pushes the tag, and makes the release's page on GitHub with that section. Every kiosk builds it on its next run. Nothing else makes a release. |

| To | Read |
| --- | --- |
| Understand the design | [docs/DESIGN.md](docs/DESIGN.md) |
| Know why it is the way it is, and what is still to settle before production | [docs/DECISIONS.md](docs/DECISIONS.md) |
| Run a kiosk | [deploy/README.md](deploy/README.md) |
| Set up the tenant for Sign in with Microsoft | [docs/MICROSOFT365.md](docs/MICROSOFT365.md) |

## License

Apache License 2.0 with the Commons Clause, in [LICENSE](LICENSE): use it, change it and share it, in a business too. Selling it is the one thing the license does not grant, and that includes selling hosting or support whose value comes mainly from it.
