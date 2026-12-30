# Running a kiosk

This is the operator reference. The three setup steps are on the [main page](../README.md); the design is in [docs/design](../docs/design/README.md). The lab's end-to-end test (`scripts/lab/e2e`) covers setup, the update run and its rollbacks, the removal of the web server settings, the return to Alpine's web server, and a rebuild from a snapshot.

| File | Description |
| --- | --- |
| `provision/provision.sh` | Provisions an empty Alpine container as a running kiosk. Idempotent. |
| `provision/known_hosts` | The SSH host keys that GitHub publishes. Used only with a deploy key. |
| `update/visitor-update` | The update run: packages, the latest release, the newest web server, the health checks and the rollback. |
| `openrc/visitor`, `openrc/caddy` | The service scripts of the service and of the web server. |
| `openrc/visitor.logrotate` | Log rotation for the service log and the update run log. |
| `caddy/Caddyfile` | The default Caddy configuration. It names no host, so it is the same on every installation, and it stays in use until the root job writes one of its own: for a change made on the Web Server or TLS Certificate page, or to keep the `Strict-Transport-Security` header of the release that set the installation up. |

## Setup

The container settings and the setup commands are on the main page. The container is unprivileged, with nesting disabled and no bind mounts. Its size is set by the builds that run inside it; the service itself uses about 20 MB.

The script's steps are described in [docs/design/operations.md](../docs/design/operations.md). Its last step is the first update run, which builds and starts the latest release of the repository the clone came from, and then the web server, Caddy; until that is built, Alpine's Caddy serves. The script then prints the result. If the kiosk does not answer after it, the script prints the end of `/var/log/visitor-update.log` and stops: resolve the cause and run the script again. If a part of that run failed and the kiosk answers all the same, as when only the web server could not be built, the script says so and goes on, and the next update run tries again. A second run changes nothing.

Until the password of the account `admin` is set with a setup code ("Recover Administrator access" below has the same command), nobody can sign in, and `/healthz` reports `default_password`.

### Seed files

Seed files are optional. To configure an installation fully before the first sign-in, place any of these files in `/root/visitor-seed` in the container before running the script (or pass another folder as the script's argument), and delete the folder afterwards:

| File | Content |
| --- | --- |
| `cert.pem`, `key.pem` | The certificate for the kiosk's hostname, followed by its chain, and its private key. The script checks that the two form a key pair before replacing anything. |
| `visitor.env` | `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS`, one `KEY=value` per line ("Configuration" in `docs/design/interface.md`). Values are taken literally: no quotes, no expansion. The service applies each value once, and only to a setting an Administrator has not yet set; after that, these settings are changed on the Sites and Settings pages. The time zone of the first site becomes the container's time zone. |
| `repository` | The URL of the repository to follow, on one line, if it differs from the repository the script was cloned from. |
| `deploy_key`, `known_hosts` | For a private repository; see below. |
| `goproxy` | The URL of a Go module proxy, on one line, for a site that keeps its own. Without the file a kiosk asks `proxy.golang.org`. Either way a module version that no release has named yet is checked against Go's checksum database, `sum.golang.org`, unless the proxy answers for that too. A user name or password in the URL is percent-encoded. |

An example of `visitor.env` follows. `VISITOR_BASE_URL` is the HTTPS address without a path. `VISITOR_SITES` is a list of `code=time zone`, separated by commas, without spaces: a code is 2 to 8 capital letters or digits, a time zone is a name from the time zone database. `VISITOR_RETENTION_DAYS` is a whole number of days; without it, a new installation keeps guests' details for two years. The script stops if the time zone of the first site is unknown; any other value that cannot be applied is reported in the service log and stops nothing.

```
VISITOR_BASE_URL=https://visitor.example.com
VISITOR_SITES=HQ=America/New_York,LAB=Europe/Vienna
VISITOR_RETENTION_DAYS=365
```

### A private repository

A kiosk reads a public repository over HTTPS without credentials, and a private one with a deploy key. An address with a password, or a web address (HTTPS or HTTP) with a user name, is refused, because each process in the container could read it on git's command line: every update run then reports `The repository address has credentials: use a deploy key.` and installs no new release until the address is replaced; the packages and the web server are still updated. To follow a private fork on GitHub, add a read-only deploy key to the fork and place three files in the seed folder: `repository` with the SSH address (`git@github.com:<owner>/<name>.git`), `deploy_key` with the private key, and, for a host other than GitHub, `known_hosts` with that host's key. No release changes the host keys afterwards: if the host replaces its key, fetches fail until the new key is written to `/etc/visitor/known_hosts` by hand. The container cannot clone a private repository before it has the key, so copy the repository's `deploy/` folder into the container instead (as an archive with `pct push`, or from a clone made elsewhere) and run `sh deploy/provision/provision.sh` from there.

## Scheduled tasks

- **Every minute**, from root's crontab: `visitor system`, the root job (the only part of the binary that runs as root). It applies the changes an Administrator requested on the Web Server, TLS Certificate and Updates pages, and starts the update run when it is due. It reverts a change that Caddy rejects, after which the service does not respond, whose served certificate and TLS settings do not match the request, or that needed a browser's confirmation and got none within three minutes. It keeps watching for requests for the rest of the minute, so a change requested on a page starts within seconds. It deletes the files of the service log and the update run log that are past the log retention period set on the Settings page. It returns its results to the pages through `/var/lib/visitor-update/system.json`.
- **Daily after 02:00** in the container's time zone, plus a random delay of up to 30 minutes, unless the Updates page sets other days, another start time or delay, or disables automatic updates: `visitor-update` ("Update run" in `docs/design/updates.md`). It upgrades the packages, then builds and starts the highest release tag on `main` newer than the running release, then the newest Caddy, each with the newest version of every Go module. Without a newer one, it builds the running one again if the Go package or a module changed. For the web server that is so on most nights: of its about 150 modules, one or more have a new version on most days, and its restart interrupts connections for up to three seconds. A build that fails its health check is rolled back, recorded with the cause in `/var/lib/visitor-update/failed` or, of the web server, in `failed.caddy`, and not attempted again. Exception: if the previously running release also fails the same check, a system package is the likely cause, so the run reports this and stops.
- **When the container starts, and daily at 02:00**, from root's crontab: `visitor-update` without an argument, a repair. It ends at once unless a program in use was built for a newer processor than this host's, or an update run was cut short ("Move the container to another host"). An update run puts the start's line, like that of the root job, back into the crontab if it is missing; a line with a `#` in front stays off.
- **The result** is written to `/var/lib/visitor-update/status`: the time, a few notes, and an `update_failed` line while that alert is raised. An update run raises and clears it; the service also raises it while it cannot read this file. The root job raises `certificate_expiring` and `tls_failed` itself, through its result file, within a minute of the cause, and `acme_failed` as described under "When it does not work". The service reads the file every minute, shows the alerts in `/healthz` and on every Administrator page, and logs each change of them (`an alert was raised`, `an alert was cleared`). It measures the disk as often, except during an update run, and raises `disk_low` while less than 500 MB is free: free space on it, or enlarge it, before it is full ("The kiosk does not answer"). `/var/lib/visitor-update/log` holds the step-by-step output of one run (the current or the most recent), which the Updates page displays as it is written.

To start an update now, select Update now on the Updates page, or run `/etc/periodic/daily/visitor-update --now`. To check for newer packages and a newer release without changing anything, select Check for updates on the same page, or run the script with `--check`. The script prints nothing: in a second shell, `tail -F /var/lib/visitor-update/log | cat -v` shows the run as it goes. A check leaves the status file as it is and, like every run, adds its output to `/var/log/visitor-update.log` when it ends. The exit status is 0 for a run that reached its end, 1 if a step stopped the run or its part for the web server or for the service, 2 for an unknown argument, and 75 for a run that waited ten minutes for another run to end and did nothing, which only `/var/log/visitor-update.log` says.

The schedule is read in the container's time zone, shown beside the start time on the Updates page. Provisioning sets it from the first site in `visitor.env`. A container set up without that file has no time zone of its own and reads its schedule in UTC: choose a start time that suits that, or set the time zone. To set it on an installed kiosk, place a `visitor.env` with a `VISITOR_SITES` line in a seed folder and run the provisioning script again, from a new clone as on the main page. The script links `/etc/localtime` to the time zone of the first site in that line, restarts cron and the service, and ends with an update run. Sites already on the Sites page do not change.

## File locations

| Path | Description |
| --- | --- |
| `/usr/local/lib/visitor/<tag>-<commit>-<go version>[+<level>]_<inputs>/` | A release: the binary, the `go.mod` and `go.sum` it was built from, the file `inputs`, which names everything that decides the build (`<inputs>` is a digest of it), and the five files of this folder that the system uses |
| `/usr/local/lib/caddy/<version>-<go version>[+<level>]_<inputs>/` | A build of the web server, likewise, with its service script. `held` names the modules that are not at their newest version. The folder `alpine` stands for Alpine's web server until two builds are there. |
| `/usr/local/lib/visitor/current`, `/usr/local/lib/caddy/current` | Links to the running release and to the running web server. Only the update run changes them. |
| `/usr/local/bin/visitor`, `/etc/init.d/visitor`, `/etc/caddy/Caddyfile`, `/etc/logrotate.d/visitor`, `/etc/periodic/daily/visitor-update` | Links into the release's `current`, created once during provisioning |
| `/usr/local/bin/caddy`, `/etc/init.d/caddy` | Links into the web server's `current`, created with its first build. Until then Alpine's Caddy runs, `/usr/sbin/caddy`; its package is removed once two builds are there. |
| `/etc/visitor/` | The certificate and its private key (`tls/`), the repository address, the settings file, the SSH host keys of the repository's host (`known_hosts`), the deploy key and the module proxy's address (`goproxy`) if they were provided, the web server configuration once it has been changed on a page (`web/`), and for certificates from Let's Encrypt the settings that root writes and the DNS provider's credentials that the root job writes from the page's (`acme/`) |
| `/etc/conf.d/caddy` | Written by the root job once the web server configuration has been changed on a page: it starts Caddy with the configuration in `/etc/visitor/web/` (`caddy_opts`) and in the chosen FIPS 140-3 mode (`caddy_fips`, `on` or `off`). Other lines stay. |
| `/var/lib/visitor/` | The database (`visitor.db`), the snapshots (`snapshots/`), the safety copies (`before-*.db`) and the database tuning (`database.json`). One folder of settings, with their secrets, for each of: the backups (`backup/`), the sign-in sources (`auth/`), the Microsoft 365 registration and its private key (`m365/`), email and the SMTP password (`mail/`), and auditing (`audit/`). The pages' requests to the root job and the credentials of the DNS provider for certificates from Let's Encrypt (`system/`), and the uploaded logo and background (`media/`). The folder to preserve, besides the service log. |
| `/var/lib/visitor-update/` | The fetched repository, the status file, the output of the last run, what is newer than the installed components and what the last package upgrade replaced (`modules`, `modules.caddy` and `packages`, for the Updates page), the lists of failed builds (`failed` for the service, `failed.caddy` for the web server), the files `pending` and `pending.caddy` while a build is being verified, the digest of the last setup code (`setup.json`), and the root job's responses to the pages, among them the list of the ACME client's DNS providers (`acme-providers.json`) |
| `/var/lib/visitor-build/` | The home of the build user `visitor-build`. `modules/` holds the packed Go modules of the builds above, from which they are built again without network, and in `fetched/` what a download brought before it failed. The folder of a running build, `work/`, takes up to 2 GB. |
| `/var/lib/visitor-acme/` | The home of the user `visitor-acme`, empty until certificates from Let's Encrypt are set up: the ACME account, the certificates of tests (`staging/`) and orders (`production/`), and the last run's result |
| `/var/log/` | `visitor/visitor.log`: the service log in JSON lines, written by the supervisor and not writable by the service. `visitor-update.log`: the output of every update run. Both are rotated daily after 02:00 to a file named for that day, such as `visitor.log-20261225`, which therefore holds mostly the lines of the day before and is compressed a day later. `caddy/caddy.log`: Caddy's own log, which holds no request, not even one that failed or was cut off |

## The kiosk does not answer

The tablets and the staff pages get no page, or an error from the web server, or every check-in and sign-in is refused. Enter the container from the Proxmox host with `pct enter <id>`, and look in this order:

```sh
df -h /                                    # the disk: when it is full, nothing can be saved or logged
rc-service caddy status                    # the web server
rc-service visitor status                  # the service
curl --insecure https://localhost/healthz  # the service, through the web server
tail -n 20 /var/log/visitor/visitor.log-???????? /var/log/visitor/visitor.log  # the service log, the latest file last
tail -n 20 /var/log/caddy/caddy.log        # the web server's own log
cat /var/lib/visitor-update/status         # the last update run: its time, its notes, its alerts
tail -n 40 /var/lib/visitor-update/log | cat -v  # the output of that run
```

Where the Web Server page restricts the web server to hostnames, it does not answer `localhost`: use the name in `/etc/visitor/web/host` and add `--connect-to '::127.0.0.1:'` to the `curl` command. The web server listens on `127.0.0.1` whatever its listening addresses are, and the health route is open to every network, so this check works under every setting. While a hostname requires client certificates, the file names `localhost` again: the web server then answers the health route under that name to the container alone, and nothing else.

| Finding | Next step |
| --- | --- |
| The tablet's page, the sign-in page and `/healthz` answer, but check-ins, sign-ins and the pages of signed-in staff fail, and the service log has no line from that time | The disk is full (`df -h /`), which the alert `disk_low` announces beforehand. Free space on it, or enlarge it on the Proxmox host with `pct resize <id> rootfs +2G`. Everything works again without a restart. The database is not damaged: do not replace it. |
| The service log ends with `the service stopped` and an error about the database | "Recover from a database that cannot be opened" |
| The service or the web server has not answered since an update run switched to a new build | The manual rollback under "Recover from a failed release" |
| The web server is stopped, and the status file says `No earlier build to restore.` | FIPS 140-3 mode is required, and no build of the web server served in it. Resolve the cause that the status file names, or disable the mode as under "Recover from a web server lockout" and wait a minute. Then run `/etc/periodic/daily/visitor-update --now`, which builds the web server again. |
| The status file says `A system package is the likely cause.` | Neither the new release nor the previous one passed the health check after the package upgrade, so the run stopped. Repair the package, or wait for its fix, then run `/etc/periodic/daily/visitor-update --now`. |
| Both are started, and the web server answers the container but not the network | "Recover from a web server lockout" |
| The web server does not stay started, and its log says `cannot assign requested address` | A selected listening address is no longer one of the container's: "Recover from a web server lockout" |
| The container was moved to another host, and neither the web server, the service nor the root job starts | "Move the container to another host" |

## Recover from a failed release

`/healthz` reports `update_failed`, the staff pages say that the last update failed, the kiosk runs the previous release, and the status file names the failed tag and the cause. To resolve it, publish a release with a higher tag: the next run builds it, and the alert clears. The same tag is tried again once Alpine has another version of Go. To retry it earlier, for example after a package turned out to be the cause, remove its lines from `/var/lib/visitor-update/failed` and run the update. A failed build of the web server is named the same way and recorded in `failed.caddy`. The next version of Caddy or of the module at fault resolves it; a new release of Belvedere, a change applied on the Web Server page and another certificate each clear that list, except what an operator wrote into it.

To roll back to the previous release by hand:

```sh
cd /usr/local/lib/visitor
ls -l                                 # current points to the running release; the others are the ones kept
cd <the older folder> && ln -sfn "${PWD##*/}" ../current.new && mv -Tf ../current.new ../current
rc-service visitor restart && rc-service caddy restart
```

The link holds the folder's name without the slash with which a shell completes it.

The web server is rolled back the same way, in `/usr/local/lib/caddy`, with `rc-service caddy restart` alone. The folder `alpine` there is Alpine's web server, which cannot serve in FIPS 140-3 mode: disable the mode before you choose it. A release before v0.31.0 runs with Alpine's web server only: before a rollback to one, go back to that ("Go back to Alpine's web server" below).

The next run builds and starts the newer build again unless it is recorded in `failed`, or `failed.caddy` for the web server. To hold back a newer version, write its tag, or Caddy's version, alone on a line of that file, such as `v0.32.0`. To hold back a build of the running version with newer modules, write that version, a space, and the last part of the build's folder name (`<go version>[+<level>]_<inputs>`); such a line lasts until Alpine has another version of Go. What is held back counts as failed: every update run raises `update_failed` while it is the newest, until a higher version or a module's next version is installed or the line is removed. After a rollback to an earlier release, the next run builds that release again if a module has a newer version.

A kiosk builds each release and the web server with the newest version of every Go module, and builds the running ones again when a module has a newer version. If such a build fails its health check, the kiosk goes on with the release's own module versions, or with the build it was running, and the build's line in the file has the word `modules` before the cause: that build is not tried again, the tag does not count as failed, and `update_failed` stays raised until a module's next version is built in. The word is `source` for a build that does not compile, with the same effect. If Caddy does not compile with the newest modules, the run looks for the newest ones with which it does.

What else the status file can name, each with the alert except the first:

| In the status file | Meaning |
| --- | --- |
| `Held back: <module> <version> (newest <version>)` | Caddy does not compile with that module's newest version, or the version needs a newer Go than Alpine's. Every run tries its next version. |
| `The newest modules … could not be fetched.` or `Failed step: Fetching the releases of Caddy.` | The module proxy or Go's checksum database did not answer within five minutes, nine for the web server's modules, or the proxy offered a version that the checksum database does not know. For Belvedere itself, it can also be a module whose newest version needs a newer Go than Alpine's: the log names it. The next run goes on from what arrived. `checksum mismatch` in the log means that the proxy gave another file than the one that the checksum database names: check the proxy. A kiosk that cannot reach a module proxy installs no new release and no new web server. |
| `Caddy <version> needs a newer Go and is skipped.` | That version waits until Alpine has that Go. A version before it, and newer modules, are still installed. |
| `Failed step: Selecting the FIPS module.` | Alpine's Go carries no validated cryptographic module that this release knows. The web server stays until a later release knows it. |
| `<name> needs 2200 MB of disk space: <n> MB free.` | A build starts only with 2,200 MB free for the web server, 800 MB for the service. Enlarge the disk, or free space on it. |
| `The build of <name> stopped: check memory and disk space.` | The compiler was ended, and no line of the source is the cause. The next run tries again. |
| `The web server in use rejects its configuration, too.` | A new web server was refused for a reason that is not its own, such as an installed certificate that cannot be read. `rc-service caddy checkconfig` states it. |
| `A web server change is unconfirmed: the web server stays.` | The run came while a change on the Web Server or TLS Certificate page waited for its confirmation. The next run updates the web server. |

If the newer release saved the settings of the web server, the updates and the log retention period in a newer format, the older release applies no change, orders and renews no certificate and starts no update run, and its pages say so. To leave that state, install the newer release again with `/etc/periodic/daily/visitor-update --now`, or remove `/var/lib/visitor/system/request.json`, which returns the defaults listed under "Recover from a web server lockout".

If every update run stops at `Fetching the repository` with an error about the copy itself, such as `bad object refs/heads/main`, a power failure cut a fetch short. Remove `/var/lib/visitor-update/repo.git` and run `/etc/periodic/daily/visitor-update --now`: the run makes the copy again.

### Go back to Alpine's web server

Possible whenever no build of the web server works. Alpine's Caddy has no validated cryptographic module: if FIPS 140-3 mode is required, disable it first, on the Web Server page or as under "Recover from a web server lockout". The container needs the Alpine package mirrors. As root:

```sh
apk add caddy && apk fix --reinstall caddy caddy-openrc
rc-service caddy stop
mv /etc/init.d/caddy.apk-new /etc/init.d/caddy
rm -r /usr/local/bin/caddy /usr/local/lib/caddy
rc-service caddy start
```

The next update run builds the kiosk's own web server again. To prevent that, disable automatic updates on the Updates page.

## Move the container to another host

On x86-64, a release and the web server are built for the processor of the host they were built on, and their folder names hold the microarchitecture level (`+v3`). On a host whose processor supports only a lower level, neither the web server, the service nor the root job starts. A repair, which root's crontab starts with the container, then builds both again from what the kiosk keeps and without network: the kiosk is back after a few minutes. On a kiosk updated from v0.31.0 or earlier, root's crontab has that start only from the next update run on; before it, root's daily job builds both again at 02:00. Likewise, if an update run is cut short after switching to a new build (a power failure or a kill), a repair finishes its health check and rolls back if needed: within a minute if the root job still starts, else with the container's next start or at 02:00. A repair does only that: it upgrades no package and installs nothing newer. If it fails, for example because less than 2,200 MB of disk space is free, `/var/lib/visitor-update/status` names the step, and root's daily job tries again at 02:00. To repeat it at once, run:

```sh
/etc/periodic/daily/visitor-update
```

With `--now`, the run builds both again in the same way, and then also upgrades the packages and installs what is newer, as Update now does. On a host whose processor supports a higher level, the next update run builds both again for that one.

## Recover Administrator access

Local accounts can always sign in, whatever the settings on the Authentication page and whether or not Entra ID or Active Directory respond. If the password or the two-factor authentication of the last local Administrator is lost, run as root in the container:

```sh
visitor system setup
```

It prints a setup code, which works once, for 10 minutes, and ends every earlier one. Open `https://<the kiosk's address>/admin/setup`, and enter the code and a new password. The account `admin` is then an enabled Administrator without two-factor authentication, and its earlier sessions have ended. Other accounts do not change, and nothing changes until the code is used. The command needs no restart; only the service must be running when the code is entered.

## Renew the certificate

On the TLS Certificate page, under Replace Certificate, choose Import and select the files the certificate authority or Windows provided (PEM, DER or PFX, with its password if it has one). The root job checks the certificate against its private key, its validity dates and its names, installs it, and restarts Caddy within seconds. If the page then asks for a confirmation, as for a self-signed certificate or one from another authority than the active one, select Confirm within three minutes, or the previous certificate is restored. If the certificate is rejected or Caddy does not accept it, nothing changes. The page can also generate the private key and the CSR, so that only the issued certificate needs to be imported.

To renew by hand, as root: replace the two files in `/etc/visitor/tls/`, `cert.pem` (the certificate, followed by its chain) and `key.pem` (its private key, without a password), both with the owner `root:caddy` and the mode 0640, and run `rc-service caddy restart`. Caddy's admin endpoint is disabled, so a reload is not possible; the restart takes up to three seconds, while open connections end. `certificate_expiring` clears within a minute.

## Certificates from Let's Encrypt

A kiosk whose hostname is in a public DNS domain can get its certificate from Let's Encrypt, issued and renewed by the kiosk itself. The private CA, the CSR and the import remain available, and the active certificate stays until one from Let's Encrypt replaces it. A certificate from Let's Encrypt names one hostname, so it is not available while the Web Server page separates the Administration and Kiosk hostnames: each page refuses the second of the two settings. The CA checks that the kiosk controls the name by one of three methods, chosen on the TLS Certificate page:

| Method | How the CA checks the name | Needs |
| --- | --- | --- |
| DNS (DNS-01), the default | A TXT record that the kiosk writes for each order, through a DNS provider | The provider's credentials, entered on the page. The kiosk makes outbound connections only. |
| HTTP (HTTP-01) | A response the CA requests from the kiosk at port 80 | The hostname's address record pointing at the kiosk, and port 80 reachable from the internet, set on the Web Server page to Redirect to HTTPS or to ACME challenges only. |
| Persistent DNS record (DNS-PERSIST-01), preview | One TXT record, published once, that names the kiosk's account with the CA | Nothing in the container. A draft standard: Let's Encrypt offers it in its staging environment only, so an order fails until it is offered in production. |

TLS-ALPN-01 is not offered: Caddy holds port 443.

Let's Encrypt is set up on the TLS Certificate page alone, the DNS provider's credentials included: an Administrator needs no terminal.

**The ACME client** is Alpine's package `lego`, which runs as the user `visitor-acme`. Both are on every kiosk, with or without certificates from Let's Encrypt: the root job installs the package in the kiosk's first minute (about 73 MB of disk), lists its DNS providers for the page, and lists them again after an upgrade of the package. A package that could not be fetched is asked for again every ten minutes.

**The DNS provider's credentials** are entered by an Administrator, in a field for each variable that lego lists for the provider (`lego dnshelp --code <provider>`). The service keeps them in `/var/lib/visitor/system/acme-credentials.json`, readable by the service user alone. Within a minute the root job checks them against lego's list and writes them to `/etc/visitor/acme/<provider>.env`, readable by root and the group `visitor-acme` (mode 0640), from which lego gets them in its environment. No value appears again: not on a page, in a download, in the logs, in the request to the root job or in the job file the ACME user reads. The root job owns every `.env` file in `/etc/visitor/acme/`: it removes one that the choices on the page do not use, so a file written there by hand does not last. Two kinds of credentials cannot be entered: a variable that names a file (its name ends in `_FILE` or `_PATH`), and the provider `exec`, which runs a program.

**In the container**, as root, two files in `/etc/visitor/acme/`, both optional and needed only for a CA other than Let's Encrypt or for other resolvers:

| File | What it holds |
| --- | --- |
| `eab.key` | An external account binding, for a CA that demands one: `KID=` its key identifier and `HMAC=` its MAC key. Let's Encrypt does not. |
| `acme.conf` | Settings for a CA other than Let's Encrypt, and the resolvers (below). |

Write `eab.key` readable by root only (`chmod 600`). Within a minute the root job makes it readable by the group `visitor-acme` as well (mode 0640), and refuses a file that every user can read, or a link. The page names a file that cannot be used. No value of it ever appears on the page, in the logs, or in the job file the ACME user reads.

| Setting in `acme.conf` | Meaning |
| --- | --- |
| `RESOLVERS` | Resolvers for lego's queries and for the check of the challenge name, separated by spaces, as `host` or `host:port`. Default: the container's own. |
| `DIRECTORY`, `STAGING`, `TRUST`, `ROOTS` | An ACME CA other than Let's Encrypt: its directory and its directory for tests (`https://` only), and the names of two PEM files beside `acme.conf`: the CAs that its directory's certificate chains to, and the roots an issued certificate must chain to. Leave them out for Let's Encrypt. |

### DNS-01 through RFC 2136

The page lists every DNS provider that lego supports except `exec`, each with its own variables (see lego's documentation of the provider). Only `dnsupdate`, lego's RFC 2136 provider, is tested in the lab. It works with any name server that accepts updates signed with a TSIG key (BIND, Knot, PowerDNS, and providers that offer RFC 2136), and its key can be limited to TXT records in one small zone:

1. Create a zone used only for validation, such as `acme.example.net`. Windows DNS signs updates only with GSS-TSIG, which this setup does not use: delegate the zone to one of the others.
2. Create a TSIG key for the kiosk (`tsig-keygen -a hmac-sha256 kiosk-acme > tsig.key` with BIND's tools) and allow it to write TXT records in that zone and nothing else. In BIND:

   ```
   zone "acme.example.net" {
       type primary;
       file "/var/bind/dyn/acme.example.net.zone";
       update-policy { grant kiosk-acme zonesub TXT; };
   };
   ```

   Never give the kiosk a key that can write the organization's own zone.
3. In the hostname's own zone, point the challenge name into the validation zone: `_acme-challenge.kiosk.example.net. CNAME kiosk.example.net.acme.example.net.` lego follows the CNAME and writes the record there.
4. On the TLS Certificate page, with the provider `dnsupdate` saved, enter these four values (the last three are under Additional configuration, and are the three parts of `tsig.key`):

   | Variable | Value |
   | --- | --- |
   | `DNSUPDATE_NAMESERVER` | The validation zone's primary name server, which takes the updates, such as `ns1.example.net:53` |
   | `DNSUPDATE_TSIG_KEY` | The key's name: `kiosk-acme` |
   | `DNSUPDATE_TSIG_ALGORITHM` | The key's `algorithm`: `hmac-sha256` |
   | `DNSUPDATE_TSIG_SECRET` | The key's `secret`, without the quotation marks |

   Enter all three parts of the key: the algorithm must be the one the key was generated with. `tsig.key` itself is not copied to the kiosk.

### HTTP-01

Point the hostname's A or AAAA record at the address where the kiosk's port 80 is reached from the internet, and keep port 80 on the Web Server page at Redirect to HTTPS, its default, or at ACME challenges only. Caddy passes the CA's request to the ACME client, which answers it while it orders, and redirects every other request or, with challenges only, answers it with 404. While HTTP-01 is the saved method, the Web Server page does not disable port 80, and while port 80 is disabled, the TLS Certificate page does not save HTTP-01: each notice names the page on which to change the other setting first. Nothing else is needed.

### DNS-PERSIST-01 (preview)

The test shows a TXT record on the page, at `_validation-persist.<hostname>`, that names the CA and the kiosk's account. Publish it in the hostname's zone and leave it there: the CA checks it at every order, and the kiosk writes no DNS. The test uses the staging environment's account, and the first order shows a second record for the production account: publish both. Anyone who can use that account can have the name validated, so remove the record when the kiosk stops using Let's Encrypt.

### On the TLS Certificate page

Under Replace Certificate, choose Let's Encrypt and fill in the form from top to bottom: the hostname and, optionally, a contact address for the CA's account; the validation method; for DNS-01 the DNS provider and its credentials; and the key type. Then select Get certificate.

For DNS-01, the list holds every DNS provider of the installed lego. Choosing one shows its fields at once and saves nothing; in a browser without scripts, select Show fields. The fields are in lego's two groups: the credentials, and Additional configuration for the variables that lego calls optional. A variable that lego lists as an alias of another one has no field: enter the value under the name it is an alias of. That group is unfolded where lego names fewer than two credentials (for `dnsupdate` it holds the TSIG key) and where one of its variables has a saved value. Every field is a password field, and a value is never shown again: the field shows asterisks, and a note says that one is saved. A field left blank keeps its value. To remove values, tick Replace the saved values: every saved value whose field is left blank is then removed. The values of one provider are kept: values saved for another provider replace them. A value is one line of at most 4,096 bytes.

The first time, Get certificate asks the CA for its subscriber agreement, which the page shows above the buttons within seconds: read it, accept it, and select Get certificate again. If the CA names no agreement, the page says so in its place and there is none to accept. It then saves the form and does what remains, and the list under the buttons follows it step by step. First comes a test: it checks the hostname, the credentials, for `dnsupdate` that the challenge name holds no TXT record, and the CA, and orders a certificate from the CA's staging environment, which no browser trusts and which is never installed. That order shows what the CA and the name server judge: the hostname's address record, the domain's CAA records, and whether the name server takes the update. Once it has passed, the kiosk orders the real certificate and installs it, through the same checks as an imported one and without a confirmation. A test and an order each take from seconds to a few minutes, while the CA validates the hostname; pressing a button again does not hurry them. If the test fails, the list names the step and nothing is ordered: remove the cause and select Get certificate. Test only runs the test and turns nothing on. From then on the kiosk renews the certificate by itself, and the button is Save and test: a change of hostname, key type, method or provider is tested again before the next order. Every certificate Let's Encrypt issues is published, with its hostname, in the public Certificate Transparency logs.

The web server restarts with the new certificate. A browser tab that was opened with the previous certificate, after its warning was passed, can keep showing that warning: close it, and open the page in a new tab, at the certificate's hostname.

If the domain has CAA records, add `0 issue "letsencrypt.org"` for the hostname or the domain. A record with `validationmethods` must name the method chosen.

| On the page | Meaning |
| --- | --- |
| Check renewal | Asks at once whether a renewal is due, and renews if it is. At most once in ten minutes. |
| Pause renewal | Stops the daily renewal and keeps everything else. The certificate stays active until it expires. |
| Disable Let's Encrypt | Clears the choices and removes the saved credentials of the DNS provider. The active certificate stays until another replaces it. While the status reads Disabled, the button is Delete Let's Encrypt settings. The client stays installed, and its account and certificates stay in `/var/lib/visitor-acme/`. |

### When it does not work

The page names the step of the last test or order that failed, and what the CA or the name server said.

| Finding | Next step |
| --- | --- |
| The DNS providers are not listed | The root job lists them within a minute of installing the client. If the page still waits for the list, the line above the form says why the client could not be installed: the container must reach Alpine's package repository. |
| The DNS provider `exec` is not offered | A release up to v0.34.0 offered lego's provider that runs a program. Nothing is ordered through it: select another DNS provider, enter its credentials and select Save and test. The other settings of the kiosk are unchanged. |
| Not configured | Enter the credentials of the DNS provider on the page and select Get certificate, or Save and test once Let's Encrypt is enabled. If the page shows no fields for the provider, it says why: lego does not list the provider, or lists no variable of it that can be entered on a page. |
| The saved credentials cannot be used | The root job checks them against lego's list and names the variable and the reason. Enter that value again. Saving any value also drops a saved one whose variable lego no longer lists. |
| `eab.key` refused | Write the file readable by root only, not as a link. |
| A line of `acme.conf` refused | Only the five settings are allowed, and for `TRUST` and `ROOTS` a file name, never a path. |
| Credentials failed | A value is missing: `dnsupdate` needs `DNSUPDATE_NAMESERVER`. Or a line of `eab.key` sets nothing, which the page names, or the file lacks `KID` or `HMAC`. |
| Challenge name failed | A TXT record that the kiosk did not write is at the challenge name, or at the name its CNAME record points to: another client may be validating the same name. Remove it, or point the challenge name at a name that nothing else uses. If the records could not be read, check `RESOLVERS` and the container's resolver. |
| Certificate authority failed | The container cannot reach the CA over HTTPS, the agreement changed (accept it again), or the container's clock is more than five minutes off. |
| The order fails after the checks passed | DNS-01: usually the provider refused the update (for RFC 2136, `REFUSED` or `NOTAUTH`: the key's name, algorithm or secret differs from the name server's, its policy does not allow TXT in the zone, or `DNSUPDATE_NAMESERVER` names a server that does not hold the zone; without an answer, check the firewall for TCP and UDP 53), or the client waited a minute in vain for the record at the zone's name servers, which it reaches by their host names through the container's resolver. HTTP-01: the hostname has no A or AAAA record that points at the kiosk, or the CA could not reach port 80 there. DNS-PERSIST-01: the record is not published yet, or the CA does not offer the method. Every method: a CAA record of the domain allows other CAs and not this one, or not by the method chosen. |
| `acme_failed` | Orders have failed for a day, nothing could be ordered for a day while Let's Encrypt is enabled (the TLS Certificate page says what is missing), or a certificate from the CA failed the root job's checks and is retried every hour. The active certificate is unchanged. |

To see a run in full, as root: `cat /var/lib/visitor-acme/result.json`. lego's own folders are `/var/lib/visitor-acme/staging/` and `production/`. Neither holds a credential, and the page and the logs never show one.

### Restore onto another host

A snapshot holds none of the Let's Encrypt settings. A copy of `/var/lib/visitor/` holds the choices made on the page and the DNS provider's credentials, but not `eab.key`, `acme.conf` or the client's account. If the old container had those two files, write them again on the new one as above. With the data directory copied from the old disk, open the TLS Certificate page and select Save and test: orders wait until the new container has tested the choices. From a snapshot, enter the choices and the credentials again. The new container registers its own account with the CA, so DNS-PERSIST-01 needs its records published again; meanwhile the old container's certificate can be imported. Before the old container is discarded, disable Let's Encrypt there, or revoke its credentials with the DNS provider, so that two kiosks never renew the same name.

To stop using Let's Encrypt for good, select Disable Let's Encrypt, remove the CNAME or the persistent records and the credentials from the DNS provider, and remove `/etc/visitor/acme/` and what `/var/lib/visitor-acme/` holds from the container. The kiosk never revokes a certificate: if its key was exposed, revoke it with the CA's own tools.

## Web server settings

The Web Server page opens on its Overview, which lists the active settings, and shows one section of its settings at a time under the tabs Hostnames, Client Certificates, Networks, HTTP and TLS. Save, Preview and Restore defaults apply to every section together, also to those out of view.

The settings beyond the TLS choices, and what each means for the network:

| Setting | Choices | Notes |
| --- | --- | --- |
| HTTP Versions | HTTP/1.1 and HTTP/2 (both by default), HTTP/3 (off by default) | HTTP/1.1 or HTTP/2 stays on, and port 80 answers over HTTP/1.1 whatever is selected. Without HTTP/1.1, a client that speaks it alone gets no answer on port 443: check the reverse proxy in front of the kiosk and the monitoring of `/healthz` first, since many of them do. Without HTTP/2, a client that speaks it alone cannot connect. Turning either off must be confirmed (below). HTTP/3 opens UDP port 443. |
| Port 80 | Redirect to HTTPS (default), ACME challenges only, Disabled | A redirect keeps the host, the path and the query. With challenges only, every request but the CA's HTTP-01 validation is answered with 404. Disabled opens no listener, so HTTP-01 validation cannot be used. While the hostnames are restricted, only a listed name is redirected. |
| HSTS | Enabled or not; Max age of 1 hour, 1 day, 7 days, 30 days, 6 months, 1 year or 2 years; Include subdomains | A browser that received the header refuses HTTP for the hostname until the age has run out, and with Include subdomains for every host below it: tick it only if all of them serve HTTPS. Disabled sends `max-age=0`, which makes a browser forget the policy at its next visit. A new installation sends one year without subdomains. An installation that a release without this setting set up keeps two years with subdomains until an Administrator saves another header. |
| Restrict to listed hostnames | Up to 16 hostnames or addresses | A request for any other name is not answered. Accepted only from a browser that opened the page under a listed name. An IPv6 address is entered with or without brackets, and the certificate must name it as an IP address. |
| Require matching TLS server name (SNI) | Enabled or not (default) | A request whose Host header is not the server name of its TLS connection is refused with 421. A client that connects by IP address sends no server name and is refused too, so tablets and monitoring must use a hostname. Recommended where the hostnames are restricted. Accepted only from a browser that opened the page under a hostname. |
| Separate Administration and Kiosk hostnames | Disabled (default), or each listed hostname assigned to Administration or to Kiosk | An Administration hostname serves the staff pages and answers the kiosk's paths with 404; a Kiosk hostname serves the tablet's page and answers every staff path with 404. Requires both settings above, at least one hostname for each, and one certificate that covers every listed hostname. Accepted only from a browser that opened the page under an Administration hostname. Not available together with certificates from Let's Encrypt, which are ordered for one hostname. |
| Client Certificates | Disabled (default), Optional, Required: for all hostnames, or for the Administration and the Kiosk hostnames each while they are separate | Required refuses the TLS connection of a client without a certificate from a trusted CA; Optional verifies a certificate if the client presents one and refuses an invalid one. A hostname has one policy, whatever the path. Requires both hostname settings above, TLS 1.3 only and no trusted proxies. |
| Trusted CA Certificate | Up to 8, each pasted as the PEM text of one certificate and trusted for all hostnames, for the Administration hostnames or for the Kiosk hostnames | The certificate of the authority that issues the client certificates, a root or an intermediate, never a private key. The page shows its Subject, Issuer, Validity Period and Fingerprint: compare the fingerprint with the authority's own before saving. The last CA trusted for hostnames that ask for certificates cannot be removed. |
| Administration Access | Allow all networks (default), or up to 32 addresses and CIDR ranges | Administration is every staff page, for Hosts and Administrators alike, with sign-in, setup, the Entra ID callback, exports and backups. A request from another network receives 403 from the web server. Accepted only from a browser whose address is in the list; the card shows that address. |
| Kiosk Access | Allow all networks (default), or up to 32 addresses and CIDR ranges | The kiosk is the tablet's page, its enrollment and its check-in requests. List the networks of the tablets. |
| Trust requests from listed proxies | Disabled (default), or up to 32 addresses and CIDR ranges | For a reverse proxy or load balancer in front of the kiosk. The client's address is then the rightmost one in the proxy's `X-Forwarded-For` header that is not itself a listed proxy. List the addresses of the proxies only: any client inside a listed range can claim any address. |
| Listening addresses | All addresses (default), IPv4 only, IPv6 only, or up to 16 selected addresses of the server | Applies to TCP ports 443 and 80 and to UDP port 443. `127.0.0.1` always listens, for the kiosk's own checks. Select only addresses that the container keeps: an address from DHCP or from router advertisements can change. |

Style sheets, scripts, logos, backgrounds and `/healthz` stay open to every network, and ACME validation on port 80 is not restricted. `/healthz` is for monitoring and for the update run: it reports the state, the build version, the digest of the agreement text and the codes of the alerts, and nothing about a person or a setting. A network restriction adds to sign-in and enrollment and replaces neither. An entry is one address (`192.0.2.10`, `2001:db8::10`) or one range (`192.0.2.0/24`, `2001:db8:1::/48`); a range must be written at its network address. A list with `0.0.0.0/0` or `::/0` restricts nothing for that family, which the page says before and after saving.

With a proxy in front of the kiosk, what the web server can check depends on where TLS ends:

- **The proxy passes TLS through** (a TCP load balancer). The kiosk's certificate, TLS versions, key exchange and server name check apply to the client itself. The kiosk sees the proxy's address as the client's, because such a proxy writes no header: do not list it as a trusted proxy, and restrict networks at the proxy or by the proxy's address.
- **The proxy terminates TLS** and opens its own connection to the kiosk. The kiosk's TLS settings and its server name check then apply to the proxy's connection, not to the client's, and what the client is offered is the proxy's to configure. List the proxy under Trusted proxies so that the networks and the limits on sign-in attempts go by the client's address, have the proxy send the kiosk's hostname unchanged in the Host header and as the server name, and let it append to `X-Forwarded-For` or set it. The kiosk reads no forwarded hostname or scheme: the proxy must be reached under the same hostname and over HTTPS, or sign-in and the tablets' cookies do not work.

### Separate hostnames

Before separating the hostnames:

1. Give the kiosk one certificate that names every hostname: on the TLS Certificate page, import one or create a signing request with all the names. With certificates from Let's Encrypt on, turn them off first.
2. Check that the public address under Settings is the hostname that will serve the staff pages. The sign-in with Microsoft returns to that address, and its redirect URI in the Entra ID registration must be that address followed by `/admin/callback` (`docs/MICROSOFT365.md`).
3. Open the Web Server page under that hostname, list every hostname, assign each, and save. Confirm within three minutes.

Afterwards staff sign in again if they used another hostname before: a browser keeps a session for the hostname it signed in under. A tablet that was enrolled under a hostname that now serves the staff pages no longer reaches the kiosk there. Open the Kiosk hostname on it and enroll it again with a new code from the Kiosks page, which names that hostname. A certificate that replaces the active one must again cover every listed hostname, or its import is refused.

### Client certificates

A client certificate is a second barrier in front of the sign-in and the tablet's enrollment, not a replacement: staff still sign in, with their second factor, and a tablet is still enrolled. The kiosk maps no account to a certificate. The web server must end the client's TLS connection itself, so client certificates cannot be combined with a trusted proxy.

1. Paste the CA certificate under Add a CA Certificate, tick where it is trusted, and choose Optional. Preview shows the scope before anything is saved. Save and confirm.
2. Install the client certificates, with their private keys, on the staff computers or tablets. The kiosk never asks for a client's private key and stores none.
3. Choose Required, save, and confirm from a browser that holds a certificate. A browser without one cannot open the page to confirm, so the change is then undone after three minutes.

Requiring certificates of the Kiosk hostnames shuts out every tablet that has none: install them first, for example through the MDM.

- **Rotation.** Add the new CA certificate and tick the same scope: certificates of both authorities are accepted. When every client holds a certificate of the new one, remove the old one, which must be confirmed.
- **Expiry.** A client certificate is refused once it has expired, and so is every certificate of a CA that has expired; the page marks an expired CA certificate. Replace the CA certificate before that day, as for a rotation.
- **Revocation.** The web server checks no revocation list and no OCSP response. A single certificate cannot be revoked at the kiosk: end the person's sign-in or remove the tablet on the staff pages, which works at once, and replace the CA to end the certificate itself.
- **Monitoring.** Under Required, `/healthz` needs a certificate like every other path of the hostname. Inside the container the health route stays reachable under `localhost`.
- **The root job** proves that a client without a certificate and one with a certificate of an unknown authority are refused. It holds no client certificate: that a trusted one is accepted is what the confirmation from the browser shows.

When the proxies change beside a restricted list, the page cannot tell in advance which address the browser will have, so the change must be confirmed (below): keep a second way to the container ready, or change the proxies first and restrict the networks in a second step.

Removing a hostname, requiring a matching server name, restricting or changing a list of networks, changing the proxies beside a restricted list, choosing other listening addresses, separating the hostnames or assigning them differently, asking for client certificates, requiring them where they were optional and removing a CA certificate from hostnames that ask for them must be confirmed like every change that can refuse a connection (below). The Preview names what the new settings refuse.

The Verification card shows the root job's last proof of what the web server serves: the TLS handshakes and the HTTP requests it made, and the state of what it knows about the installed Caddy (Confirmed, Stale with the time of the last complete answer, or Unknown). Verify now repeats the proof and Refresh capabilities asks Caddy again; both run within one minute, or after a running update, and change no setting. For HTTP/3 the Overview says whether the root job's QUIC connection inside the container succeeded ("QUIC verified locally") or could not be tried ("Connectivity not tested"). Neither shows that UDP port 443 is reachable from the network: test that from a client there, for example with `curl --http3-only`. The Overview lists the active settings with the Go release and the cryptographic module of the web server's build and the fingerprint of the certificate it serves. Under them, View configuration shows the configuration that the web server runs, which holds no key, and Recovery instructions name the file to remove after a lockout (below).

## Recover from a web server lockout

Four safeguards prevent most lockouts. The Web Server page accepts a hostname restriction only from a browser that opened the page under one of the listed hostnames, a required server name only from one that opened it under a hostname, a restriction of the Admin networks only from a browser whose address is in the list, and separate hostnames only from one that opened it under an Administration hostname. A change that refuses connections or requests the previous settings accepted, or that serves a self-signed certificate or one from another authority, must be confirmed on the page within three minutes from a browser that reached the new settings, or the root job restores the previous settings (see "Scheduled tasks" for every revert). If the settings still block access from the network, run as root in the container: `rm /var/lib/visitor/system/request.json`. Within one minute the defaults return, without a confirmation (if they cannot be applied, they are tried again at every full hour): every hostname is accepted and no server name has to match, the staff pages and the kiosk are open to every network, no proxy is trusted, every address of the container is listened on, every hostname serves the staff pages and the kiosk, no client certificate is asked for and no client CA is trusted, only TLS 1.3 is enabled, FIPS 140-3 mode is off, port 80 redirects to HTTPS, the `Strict-Transport-Security` header is the installation's default, the default update schedule applies from its next hour on, and Let's Encrypt is disabled. These defaults are less strict than the settings they replace: until the settings are saved again, the kiosk answers under any name, at any of its addresses, from any network that reaches it and without a client certificate, so restrict access at the firewall first where that matters. If a selected listening address is no longer one of the container's, the web server does not start, and its log says that the address cannot be assigned: give the container the address again, and the web server starts within seconds, or remove the request file as above. The log retention period does not change. The active certificate stays, and nothing renews it until Let's Encrypt is enabled again on the TLS Certificate page.

## The visit log fails verification

`/healthz` reports `chain_broken`, and a banner on every Administrator page says that the visit log failed verification. Select Verify visit log on the Visit Log Integrity page to list the problems. If the only one is a recorded chain head that was not found, check the two values that were entered. If they are correct, the log was rewritten or truncated after the head was recorded, or has been replaced since by a restore, a reset or a database file put in place by hand. The alert stays until a head that the log contains is entered. Any other problem means that the database was changed outside the service, or is damaged. The service continues to record visits, and nothing repairs the log. To keep the evidence, stop the service, copy `/var/lib/visitor/visitor.db*` to a safe place, and start the service again; the copy holds guests' details that no retention purge reaches. To return to an intact log, restore a snapshot on the Backups page: Restore accepts only a snapshot whose log is intact, and the visits after it are lost. Restore does not ask for a recorded chain head: if one was not found, enter it again after the restore, because a snapshot taken after the log was rewritten or truncated is accepted, too.

## Recover from a database that cannot be opened

The service opens `/var/lib/visitor/visitor.db` at every start. If it cannot open or read the file, the start ends with the line `the service stopped` and the error in `/var/log/visitor/visitor.log`, and the supervisor starts the service again two seconds later. No page is served meanwhile, so Restore on the Backups page cannot be reached.

Replace the database with the newest snapshot, as in "Put a database file in place by hand" below. The snapshots are in `/var/lib/visitor/snapshots/`, one file per weekday; the backup destination holds the same files. Visits after the snapshot are lost. Every other file in `/var/lib/visitor/` stays as it is, so no page needs to be configured again. Without a snapshot, end the procedure after its `mv` command and start the service: it creates an empty database with the account `admin`, whose password is then set with a setup code, as on a new installation. Keep the moved files in that case: they are the only copy of the visit log.

### Put a database file in place by hand

This procedure covers three cases: a database that cannot be opened, a snapshot larger than the 64 MB that Restore on the Backups page accepts, and a safety copy. Before the service migrates, restores over or resets the database, it saves it as `before-migration.db`, `before-restore.db` or `before-reset.db` in `/var/lib/visitor/`. A copy lasts seven days, or until the next one of the same name replaces it. Until then, a mistaken restore or reset is undone by putting its copy back. As root in the container:

```sh
rc-service visitor stop
aside=$(mktemp -d /root/replaced-XXXXXX)   # a new folder at each pass
mv /var/lib/visitor/visitor.db* "$aside"/
cp <the snapshot or the safety copy> /var/lib/visitor/visitor.db
chown visitor:visitor /var/lib/visitor/visitor.db
chmod 600 /var/lib/visitor/visitor.db
rc-service visitor start
```

The `mv` command also moves the files SQLite may keep beside the database (`visitor.db-wal`, `visitor.db-shm`): a write-ahead log left beside a database it does not belong to damages that database. A safety copy of a database that could not be read may have its own write-ahead log beside it, as `before-restore.db-wal` or `before-reset.db-wal`. The two belong together: copy that file to `visitor.db-wal` as well, with the same owner and mode.

The service starts with the file as it is. Unlike Restore on the Backups page, this procedure checks nothing beforehand, adds no `restore` event to the visit log, and keeps nothing of the replaced database: the users, the settings and the tablets are those of the file. A tablet revoked after the snapshot was taken is enrolled again, so revoke it again on the Kiosks page. Afterwards, check `/healthz` and Verify as described at the end of "Rebuild a kiosk", and delete the folders `/root/replaced-*` once they are no longer needed: they hold guests' details that no retention purge reaches.

## Rebuild a kiosk

The container is disposable. The data it holds that exists nowhere else is in `/var/lib/visitor/`, and the service log in `/var/log/visitor/`, unless a syslog server has it. A backup contains neither the service log nor the settings listed below.

**From a backup.** Set up a new container as above, with the same hostname. Set the password of the account `admin` with a setup code, as on every new installation, and open Backups. Under Restore, select the latest `visitor-<weekday>.db` from the backup destination as the snapshot file and select Restore database. The service restarts with the restored database: the visits up to the snapshot, the sites and settings, and the user accounts with their passwords, two-factor authentication and sites. The tablets remain enrolled, and verification on the Visit Log Integrity page succeeds. Visits after the snapshot are lost. Sign in again with a restored account.

Restore accepts a file of at most 64 MB. Put a larger snapshot in place by hand: copy it into the new container (on the Proxmox host, `pct push <id> <file> /root/<file>`) and follow "Put a database file in place by hand" above, instead of the sign-in and the upload.

A snapshot holds the database and nothing else. Configure the following again. No alert reports any of them as missing, because a feature without its settings file is disabled:

| Page | Configure again |
| --- | --- |
| TLS Certificate | The certificate: import it again, with its private key. If the key was generated on the page, for a CSR, no backup has it: generate another CSR and import the certificate issued for it. For Let's Encrypt, the choices and the DNS provider's credentials on the page, and as root the files of `/etc/visitor/acme/` if the old container had any ("Restore onto another host" above). |
| Appearance | The logo and the background: upload them again. |
| Backups | The schedule and the destination. For SSH, install the new container's public key on the target. For SMB, enter the password. |
| Microsoft 365 | Only if Entra ID, email through Microsoft 365, Teams notifications or the SharePoint visitor log was in use: the cloud and the two IDs, and a new certificate, uploaded to the app registration ("After a rebuild" in [docs/MICROSOFT365.md](../docs/MICROSOFT365.md)). |
| Authentication | Require two-factor authentication, also on an installation with local accounts only. Entra ID and Active Directory, each with its groups, the suggestion group of each site, and the bind password. |
| Notifications | The delivery method, the From address, the alert email address, the SMTP server with its password, and Teams notifications. |
| Auditing | The syslog collector, with the client certificate it may require, and the SharePoint visitor log. |
| Web Server, Updates, Database | Every value that differed from its default. The trusted client CA certificates are among them: paste each again, and separate the hostnames only once the certificate for all of them is installed. |
| Settings | The log retention period, if it was not 90 days. |

**From the old disk.** If the old disk is still readable, no data is lost. Stop the old service if it is running and copy `/var/lib/visitor/` and, to keep the service log, `/var/log/visitor/` from it (from the Proxmox host if the container does not start: `pct mount <id>` mounts its disk under `/var/lib/lxc/<id>/rootfs`). To keep the certificate, copy `cert.pem` and `key.pem` from the old disk's `/etc/visitor/tls/` into the new container's `/root/visitor-seed` first ("Seed files" above). Set up the new container. To keep the service log, first set the log retention period on the new container's Settings page to that of the old kiosk, because a new container deletes files of the log that are older than 90 days. Then run:

```sh
rc-service visitor stop
rm -rf /var/lib/visitor
# copy the old folder to /var/lib/visitor here
chown -R visitor:visitor /var/lib/visitor
chmod -R go-rwx /var/lib/visitor
# copy the files of the old log folder over those in /var/log/visitor here
chown root:visitor /var/log/visitor/*
rc-service visitor start
```

The first folder holds every setting configured on the pages except the certificate: import it again, unless it came with the seed files. The service adds its lines to the old `visitor.log`, and a syslog server also receives the lines that the old kiosk had not sent yet.

In both cases, check afterwards that `/healthz` responds with the status `ok` (`degraded` with status 200 means that an alert is raised, and `alerts` names it; with status 503 the database cannot be read or written, and the service log says why) and that Verify on the Visit Log Integrity page reports that the visit log is intact.
