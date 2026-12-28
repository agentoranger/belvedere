<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/static/belvedere-logo-dark.svg">
  <img src="web/static/belvedere-logo-light.svg" alt="Belvedere" width="378">
</picture>

Self-hosted guest management.<br>
*At your service.*

Belvedere is a visitor check-in kiosk for a lobby tablet. A guest checks in, reads and accepts the Agreement, and checks out with two taps. Staff search, export and manage visits in a browser. Optionally, Belvedere notifies the person a guest visits by email and in Teams, signs staff in through Entra ID and Active Directory, forwards its log to a syslog collector, and writes every visit to a SharePoint list.

Belvedere is a single static Go binary behind Caddy in an unprivileged Alpine LXC container, with SQLite and a tamper-evident, append-only visit log. The container updates itself: it builds each new release of Belvedere and of Caddy from source, and rolls back to the previous build if the new one fails its health check.

**Status.** Releases are numbered 0.x. What an organization settles before relying on a kiosk is listed under [Before production](docs/design/operations.md#before-production). Sign-in through Entra ID and Active Directory, email, Teams notifications, log forwarding and the SharePoint visitor log are tested in the lab against stand-ins, not yet against the real services: see [What the lab cannot show](docs/DECISIONS.md#what-the-lab-cannot-show).

## Requirements and limits

The lobby tablet runs Android 10 or later with Chrome 137 or later, locked to the kiosk's address in a kiosk browser. Staff use a desktop browser that its vendor still updates: Chrome, Edge or Firefox. Out of scope: offline queuing (the tablet stores no part of a visit, so a check-in needs the network), badge printing, photo capture, invitations sent to a guest, SAML, and native Android code.

## Set up a kiosk

Requirements: a Proxmox host, and a network from which the container reaches the Alpine package mirrors, `github.com`, and Go's module proxy and checksum database (`proxy.golang.org`, which redirects large downloads to `storage.googleapis.com`, and `sum.golang.org`) over HTTPS. No key, certificate or settings file is required.

**1. Create the container** on the Proxmox host from the latest Alpine template available:

```sh
pct create <id> <storage>:vztmpl/<alpine template> --hostname visitor \
  --unprivileged 1 --features nesting=0 --cores 2 --memory 1024 --swap 0 \
  --rootfs <storage>:8 --net0 name=eth0,bridge=vmbr0,ip=dhcp --onboot 1
pct start <id>
pct enter <id>
```

The disk of 8 GB leaves room for growth. The tested minimum is 4 GB, and a disk can be enlarged while the kiosk runs: `pct resize <id> rootfs 8G`.

**2. In the container**, run as root:

```sh
apk update && apk add git
git clone https://github.com/agentoranger/belvedere.git /root/belvedere
sh /root/belvedere/deploy/provision/provision.sh && rm -rf /root/belvedere
```

The script installs the packages, builds the latest release and its web server, Caddy, and starts them. It takes about five minutes on two cores, mostly for the web server, and ends by printing the result of the first update run and the next step. Running it again changes nothing. If it fails, the clone stays in place: resolve the cause and run the last line again.

**3. Set the Administrator password.** In the container, run as root:

```sh
visitor system setup
```

It prints a setup code, which works once, for 10 minutes. Open `https://<the container's name or address>/admin/setup`, and enter the code and a new password for the account `admin`. The browser shows a certificate warning once, because the container uses a self-generated certificate. If the code has expired, run the command again; on the Proxmox host it is `pct exec <id> -- /usr/local/bin/visitor system setup`. Then, in order:

1. On the **Account** page, enable two-factor authentication.
2. **Sites**: add each site with its time zone. **Settings**: enter the organization name and the public address, and review how long guest details (two years) and logs (90 days) are kept.
3. **TLS Certificate**: import a certificate, or generate a CSR on the page for your certificate authority. After the import, select Confirm on the page when it asks, within three minutes: otherwise the previous certificate is restored.
4. **Agreements**: publish the Agreement that guests accept.
5. **Kiosks**: register each tablet, and enter its enrollment code in that tablet's browser at `https://<the kiosk's address>/`. A code is for one tablet, is valid once, and expires after 10 minutes.
6. **Backups**: scheduled backups are disabled until a schedule is set, and backups stay on the server until an SSH or SMB destination is configured. A notice on every Administrator page names whichever is missing.

The Setup Checklist on the Dashboard lists the remaining steps. [deploy/README.md](deploy/README.md) is the operator reference: the files that configure an installation before the first sign-in, the location of every file, and recovery from a failed release, a lost Administrator sign-in and a kiosk rebuild.

## Updates

A release is a version tag on `main`. Each kiosk checks for a new release daily after 02:00, or when an Administrator selects **Update now** on the Updates page. That page also sets the update days and the start time, in the container's time zone: UTC for a kiosk set up as above, or the first site's time zone if a settings file named one. An update run upgrades the container's packages. It then builds the highest new tag, and the newest stable release of Caddy, each with the newest release of each Go module it uses, switches to it, and runs a health check. A build that fails the health check is rolled back and is not attempted again. With no new release, a run builds a running one again when Alpine brought another Go or a module has a newer release: Caddy, which has about 150 modules, on most nights. Updates need no manual intervention.

Releases are not signed. A kiosk builds and runs, unattended, whatever its repository tags as a release on `main`, and the newest release of Caddy and of every Go module of both programs: whoever can publish one of these ships code to every kiosk. Go's checksum database shows that every kiosk gets the same files, not who wrote them. The controls: follow your own fork, name a module proxy of your own (`goproxy` in [deploy/README.md](deploy/README.md)), or disable automatic updates on the Updates page and start each update with **Update now**.

A kiosk follows the repository it was cloned from: to run your own fork, clone the fork in step 2. For a private repository, see "A private repository" in [deploy/README.md](deploy/README.md).

## Development

The workstation needs only git, a POSIX shell, SSH and curl. All builds and tests run in a lab, on a Proxmox host named in a `.env.lab` file that is never committed.

| Command | Description |
| --- | --- |
| `sh scripts/lab/check` | The quality gate: formatting, the linters, every test with the race detector (in parallel, in random order), the scripts of both pages in headless browsers, the coverage floor, the time budgets of the handlers and of the store, the search for private keys and access tokens, the search for a newer release of any module, and a release build. About a minute. |
| `sh scripts/lab/e2e` | Runs the complete deployment in fresh containers, from setup to a rebuild from a snapshot (`docs/design/lab.md`). About ten minutes. |
| `sh scripts/lab/advisories` | Scans the service, Caddy and the Alpine Linux packages for published advisories, joins the findings with [the recorded assessments](security/assessments.json), and brings [SECURITY.md](SECURITY.md) up to date. Not part of the quality gate. About half a minute. |
| `sh scripts/lab/show` | Leaves one kiosk running with a build of the working tree and prints its address. |
| `sh scripts/lab/mutate [PACKAGE...]` | Measures the tests: plants one small fault at a time and lists the faults no test noticed. Not part of the quality gate. About five minutes for every package; under a minute with `-since COMMIT`, which tries only the lines changed since that commit. |
| `sh scripts/lab/bench [-base REV]` | Compares the store's benchmarks of the working tree with those of a base revision (HEAD by default), three alternating runs of each, and names each change larger than the noise. `-pkg` selects another package. Not part of the quality gate. Minutes with `-bench REGEX`, about eight for every store benchmark. |
| `sh scripts/release.sh vX.Y.Z` | Fails unless [CHANGELOG.md](CHANGELOG.md) begins with the release's section. Runs the first two commands, unless they passed on the same files within the last day, then makes the security assessment, tags the commit, pushes the tag, and creates the GitHub release page from that section and the assessment, with the SBOM, the OpenVEX document and the assessment in JSON. Every kiosk builds the release on its next update run. The only way to create a release. |

| To | Read |
| --- | --- |
| Understand the design and its decisions, one file per subject | [docs/design](docs/design/README.md) |
| See what remains to be settled before production | [docs/design/operations.md](docs/design/operations.md#before-production) |
| Operate a kiosk | [deploy/README.md](deploy/README.md) |
| Review the security assessment and policy, or report a vulnerability | [SECURITY.md](SECURITY.md) |
| Configure the tenant for Sign in with Microsoft | [docs/MICROSOFT365.md](docs/MICROSOFT365.md) |

## License

Apache License 2.0 with the Commons Clause, in [LICENSE](LICENSE). It permits use, modification and sharing of the software, including in a business. It does not grant the right to sell it, including hosting or support whose value derives mainly from the software.
