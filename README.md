<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/static/belvedere-logo-dark.svg">
  <img src="web/static/belvedere-logo-light.svg" alt="Belvedere" width="378">
</picture>

Self-hosted guest management.<br>
*At your service.*

Belvedere is a visitor check-in kiosk for a lobby tablet. A guest checks in, reads and accepts the NDA, and checks out with two taps. Staff search, export and manage visits in a browser. Optionally, Belvedere notifies the person a guest visits by email and in Teams, signs staff in through Entra ID and Active Directory, forwards its log to a syslog collector, and writes every visit to a SharePoint list.

Belvedere is a single static Go binary that runs behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log. The container updates itself: it builds each new release from this repository and rolls back to the previous release if the new one fails its health check.

**Status.** Releases are numbered 0.x. What an organization settles before it relies on a kiosk is listed under [Before production](docs/DECISIONS.md#before-production). Sign-in through Entra ID and Active Directory, email, Teams notifications, log forwarding and the SharePoint visitor log are tested in the lab against stand-ins and not yet against the real services: see [What the lab cannot show](docs/DECISIONS.md#what-the-lab-cannot-show).

## Requirements and limits

The lobby tablet runs Android 10 or later with Chrome 137 or later, locked to the kiosk's address in a kiosk browser. Staff use a desktop browser that its vendor still updates: Chrome, Edge or Firefox. Out of scope: offline queuing (the tablet stores no part of a visit, so a check-in needs the network), badge printing, photo capture, invitations sent to a guest, SAML, and native Android code.

## Set up a kiosk

Requirements: a Proxmox host, and a network from which the container can reach the Alpine package mirrors and `github.com` over HTTPS. No key, certificate or settings file is required.

**1. Create the container** on the Proxmox host from the latest Alpine template available:

```sh
pct create <id> <storage>:vztmpl/<alpine template> --hostname visitor \
  --unprivileged 1 --features nesting=0 --cores 2 --memory 1024 --swap 0 \
  --rootfs <storage>:4 --net0 name=eth0,bridge=vmbr0,ip=dhcp --onboot 1
pct start <id>
pct enter <id>
```

**2. In the container**, run as root:

```sh
apk update && apk add git
git clone https://github.com/agentoranger/belvedere.git /root/belvedere
sh /root/belvedere/deploy/provision/provision.sh && rm -rf /root/belvedere
```

The script installs the required packages, builds the latest release and starts it. It takes a few minutes, most of which is the build, and finishes by printing the result of the first update run. The script is idempotent: running it again changes nothing. If it fails, the clone stays in place: resolve the cause and run the last line again.

**3. Sign in** at `https://<the container's name or address>/admin/` with the username `admin` and the password `password`. The browser shows a certificate warning once, because the container uses a self-generated certificate. Then complete these steps in order:

1. Change the password. No other page is available until the password is changed.
2. On the **Account** page, enable two-factor authentication.
3. **Sites**: add each site with its time zone. **Settings**: enter the organization name, the public address and the retention period.
4. **TLS Certificate**: import a certificate, or generate a CSR on the page for your certificate authority.
5. **Agreements**: publish the NDA that guests accept.
6. **Kiosks**: register each tablet, and enter its enrollment code in that tablet's browser at `https://<the kiosk's address>/`. A code is for one tablet, is valid once, and expires after 10 minutes.
7. **Backups**: scheduled backups are disabled until a schedule is set, and backups are stored only on the server until an SSH or SMB destination is configured. A notice on every Administrator page states which of the two is missing.

The Setup Checklist on the Dashboard lists the remaining steps. [deploy/README.md](deploy/README.md) is the operator reference. It covers the files that can be provided for an installation that is fully configured before the first sign-in, the location of every file, and recovery procedures for a failed release, a lost Administrator sign-in and a kiosk rebuild.

## Updates

A release is a version tag on `main`. Each kiosk checks for a new release daily after 02:00, or when an Administrator selects **Update now** on the Updates page. The time is in the container's time zone: UTC for a kiosk set up as above, or the time zone of the first site if a settings file named one. The update days and the start time are also configured on that page, which shows the time zone beside the start time. An update run upgrades the container's packages, builds the highest new tag from the vendored source, switches to it, and runs a health check. A release that fails the health check is rolled back and is not attempted again. Updates require no manual intervention.

Releases are not signed. A kiosk builds and runs, unattended, whatever the repository it follows tags as a release on `main`, so anyone who can push to that repository ships code to every kiosk that follows it. The two controls are to follow your own fork, or to disable automatic updates on the Updates page and start each update with **Update now**.

A kiosk follows the repository it was cloned from. To run your own fork, clone the fork in step 2. For a private repository, see "A private repository" in [deploy/README.md](deploy/README.md).

## Development

The workstation requires only git, a POSIX shell, SSH and curl. All builds and tests run in a lab, on a Proxmox host specified in a `.env.lab` file that is never committed.

| Command | Description |
| --- | --- |
| `sh scripts/lab/check` | The quality gate: formatting, the linters, every test with the race detector, in parallel and in a random order, the scripts of both pages in a headless browser, the coverage floor, the time budgets of the handlers and of the store, govulncheck, and a release build. Takes about a minute. |
| `sh scripts/lab/e2e` | Runs the complete deployment in fresh containers, from setup to a rebuild from a snapshot, as described in "Lab test harness" in the design. Takes about six and a half minutes. |
| `sh scripts/lab/show` | Leaves one kiosk running with a build of the working tree and prints its address. |
| `sh scripts/lab/mutate [PACKAGE...]` | Measures the tests: plants one small fault at a time in the code and lists the faults that no test noticed. Not part of the quality gate. Takes about five minutes for every package, and under a minute with `-since COMMIT`, which tries only the faults in the lines changed since that commit. |
| `sh scripts/lab/bench [-base REV]` | Compares the store's benchmarks of the working tree with those of a base revision (HEAD by default), three alternating runs of each (`-pkg` for another package than the store), and names each change larger than the noise. Not part of the quality gate. Minutes with `-bench REGEX`, about eight for every store benchmark. |
| `sh scripts/release.sh vX.Y.Z` | Fails unless [CHANGELOG.md](CHANGELOG.md) begins with the release's section. Runs the first two commands, unless the lab recorded within the last day that they passed on this commit, tags the commit, pushes the tag, and creates the GitHub release page with that section. Every kiosk builds the release on its next update run. This is the only way to create a release. |

| To | Read |
| --- | --- |
| Understand the design | [docs/DESIGN.md](docs/DESIGN.md) |
| Understand the design decisions, and what remains to be settled before production | [docs/DECISIONS.md](docs/DECISIONS.md) |
| Operate a kiosk | [deploy/README.md](deploy/README.md) |
| Configure the tenant for Sign in with Microsoft | [docs/MICROSOFT365.md](docs/MICROSOFT365.md) |

## License

Apache License 2.0 with the Commons Clause, in [LICENSE](LICENSE). The license permits use, modification and sharing of the software, including in a business. The license does not grant the right to sell it, including the sale of hosting or support whose value derives mainly from the software.
