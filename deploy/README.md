# Running a kiosk

The operator's reference. Setup in three steps is on the [main page](../README.md); the design is in [docs/DESIGN.md](../docs/DESIGN.md). The lab's end-to-end run (`scripts/lab/e2e`) exercises the setup, the update run with its way back, the removal of the web server's choices and the rebuild from a backup.

| File | What it is |
| --- | --- |
| `provision/provision.sh` | Takes an empty Alpine container to a serving kiosk. Safe to run again. |
| `provision/known_hosts` | GitHub's SSH host keys, as GitHub publishes them. Used only with a deploy key. |
| `update/visitor-update` | The update run: packages, the newest release, the health check, the way back. |
| `openrc/visitor` | The service script. |
| `openrc/visitor.logrotate` | Rotation of the service's log and the update run's. |
| `caddy/Caddyfile` | Caddy's configuration as the defaults make it. It names no host, so it is the same everywhere, and it is what runs until the Web Server or the TLS Certificate page changes something. |

## Setup

The container and the four commands are on the main page. The container is unprivileged, with nesting off and no bind mounts; its size is set by the build that runs inside it, not by the service, which holds about 20 MB.

What the script does is in the design's "Operations". Its last step is the first update run, which builds the newest release of the repository the clone came from and starts it, and the script ends by printing that run's outcome. When that run fails, the script prints the end of `/var/log/visitor-update.log` and stops; run it again once the cause is gone. Running it again changes nothing.

Until the first sign-in has chosen a password of its own, `/healthz` and every page say that the default is still in place.

### What can be brought along

Nothing has to be. For an installation that is to be complete before anyone signs in, put any of these into `/root/visitor-seed` in the container before the script runs (or name another folder as the script's argument), and delete the folder afterwards:

| File | Content |
| --- | --- |
| `cert.pem`, `key.pem` | The certificate for the kiosk's host name, followed by its chain, and its key. The two are checked to be one pair before anything is replaced. |
| `visitor.env` | `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS`, one `KEY=value` a line, as the design's "Configuration" describes. A value is taken as it stands: no quotes, and nothing in it is expanded. The service takes each value once, for what no Administrator has set yet; from then on the Sites and Settings pages are where they change. The first site's time zone becomes the container's clock. |
| `repository` | The URL of the repository to follow, on one line, when it is not the one the script was cloned from. |
| `deploy_key`, `known_hosts` | For a private repository, below. |

### A private repository

A kiosk reads a public repository over HTTPS with no credential. To follow a private copy on GitHub, give the copy a read-only deploy key and bring three things in the seed folder: `repository` with the SSH address (`git@github.com:<owner>/<name>.git`), `deploy_key` with the private key, and, for a host other than GitHub, `known_hosts` with that host's key. The container cannot clone such a copy before it has the key, so copy the repository's `deploy/` folder into it instead (`pct push`, or a clone made elsewhere) and run `sh deploy/provision/provision.sh` from there.

## What runs by itself

- **Each minute**, from root's crontab: `visitor system`, root's own run. It checks and applies what an Administrator asked for on the Web Server, TLS Certificate and Updates pages, puts back a change that Caddy refuses or that leaves the service unanswered, and starts the update run when its time has come. It watches for the rest of its minute, so what a page asks for is under way within seconds. Its answer to the pages is `/var/lib/visitor-update/system.json`.
- **Every day after 02:00** on the container's clock, plus up to half an hour, unless the Updates page says other days, another hour, another delay, or not at all: `visitor-update`, whose steps are the design's "Update run". It upgrades the packages, builds the highest release tag on `main` that is newer than what runs, switches to it, and asks `/healthz` through Caddy. A release that does not answer healthy is switched back, and its tag is recorded in `/var/lib/visitor-update/failed` and not tried again, unless the release that ran before it fails the same check: that points at a system package, and the run says so and stops. When the Go package changed and there is no newer release, the running one is built again.
- **The outcome** is in `/var/lib/visitor-update/status`: the time, a few notes, and a line `update_failed` or `certificate_expiring` when that alert is raised. Both are decided by a run and by nothing else, so `certificate_expiring` is raised and cleared only where runs take place: with automatic updates on, or by a press of Update now. The service reads the file every minute and shows the alerts in `/healthz` and on every Administrator's page. What a run does, step by step, is in `/var/lib/visitor-update/log`, which holds one run, the one under way or the last, and which the Updates page shows as it is written.

To run the update at once: the Updates page's Update now, or `/etc/periodic/daily/visitor-update --now`. To only look for newer packages and a newer release, and change nothing: the page's Check for updates, or the same script with `--check`.

## Where things are

| Path | What |
| --- | --- |
| `/usr/local/lib/visitor/<tag>-<commit>-<go version>/` | A release: the binary, and the four files of this folder that the system uses |
| `/usr/local/lib/visitor/current` | A link to the running release. The update run moves it, and nothing else. |
| `/usr/local/bin/visitor`, `/etc/init.d/visitor`, `/etc/caddy/Caddyfile`, `/etc/logrotate.d/visitor`, `/etc/periodic/daily/visitor-update` | Links into `current`, made once by provisioning |
| `/etc/visitor/` | The certificate, the repository's address, the settings file, a deploy key where one was brought, and in `web/` the web server's configuration once a page has changed it |
| `/var/lib/visitor/` | The database, the snapshots, the backup settings, the sign-in sources' settings, the database's tuning, in `system/` what the pages ask of root's run, and in `media/` the uploaded logo and background. The only thing worth keeping. |
| `/var/lib/visitor-update/` | The fetched repository, the status file, the last run's output, the list of failed releases, root's answer to the pages |
| `/var/log/` | `visitor/visitor.log`, the service's log, JSON lines, written by the supervisor and not writable by the service; `visitor-update.log`, every update run's output; `caddy/caddy.log`, Caddy's own, which is no access log |

## When a release failed

The staff pages show `update_failed`, the kiosk runs the release from before, and the status file names the tag. The fix is a new release with a higher tag: the next run builds it, and the alert clears. To try the same tag again, for instance after a package was the real cause, remove its line from `/var/lib/visitor-update/failed` and run the update.

To go back to the release before the running one by hand:

```sh
cd /usr/local/lib/visitor
ls                                    # the running release and the one before it
ln -sfn <the older folder> current.new && mv -Tf current.new current
rc-service visitor restart && rc-service caddy restart
```

The next run moves forward again unless that release is recorded in `failed`: add a line `<tag> <go version>`, as the folder's name gives them, to hold it back.

## When the container moved to another host

On x86-64 a release is built for the processor it was built on, and its folder's name ends in the level (`+v3`). On a host whose processor is of a lower level the service does not start, and neither does root's minute run. The daily job notices and builds the release again, a day later at most. To have it at once:

```sh
/etc/periodic/daily/visitor-update --now
```

## When nobody can sign in

The local accounts sign in whatever the Sign-in page holds and whether or not Entra ID or Active Directory answer, so this is for the day the last local Administrator's password or second factor is lost. As root in the container:

```sh
touch /var/lib/visitor/reset-admin
rc-service visitor restart
```

The start puts the account `admin` back as a new installation has it: enabled, an Administrator, the password `password`, no second factor. It removes the file and says so in the log. Sign in and choose a new password at once: until then `/healthz` carries `default_password`.

## Renew the certificate

Import it on the TLS Certificate page, as the files the authority or Windows gave (PEM, DER or a PFX, with its password where it has one). Root's run checks it against its key, its dates and its names, installs it and starts Caddy again within seconds, and leaves everything as it was when the certificate is refused or Caddy does not take it. The page also generates the private key and the CSR, so that only the certificate the authority issues is imported.

By hand, as root: replace the two files in `/etc/visitor/tls/` (owner `root:caddy`, mode 0640) and run `rc-service caddy restart`. Caddy's admin endpoint is off, so there is no reload: the restart takes under a second. `certificate_expiring` clears with the next update run.

## When the web server's choices shut everyone out

The Web Server page takes a restriction to names only from a browser that came in under one of them, and root's run puts back a change after which the service does not answer. Should a set of choices still be wrong for the network, as root in the container: `rm /var/lib/visitor/system/request.json`. Within a minute the defaults hold again: every name answered, TLS 1.3 alone, and with them the default update schedule.

## Rebuild a kiosk

The container is disposable. What it holds that nothing else does is `/var/lib/visitor/`.

**From a backup.** Set up a new container as above, under the same host name. Sign in as the new installation's first account, choose its password, open Backups, and under Restore upload the newest `visitor-<weekday>.db` from the backup destination. The service restarts itself with that database: the visits up to the snapshot are back, the sites and settings with them, the tablets are still enrolled, and Verify passes. Every visit after the snapshot is lost. The users come back with the snapshot, with their passwords, second factors and sites, so sign in again as one of them. What a snapshot does not hold is set again: the certificate, the logo and the background are uploaded again, the backup schedule and destination chosen again (for SSH, with the new container's public key installed on the target), the Microsoft 365 page set up again where Entra ID was on, with a new certificate made there and uploaded to the registration, the Sign-in page filled in again where Entra ID or Active Directory were on, and the choices of the Web Server, Updates and Database pages made again.

**From the old disk,** when it can still be read, nothing is lost. Stop the old service if it runs, copy `/var/lib/visitor/` off it (from the Proxmox host when the container does not start: `pct mount <id>` puts its disk under `/var/lib/lxc/<id>/rootfs`), set up the new container, and then:

```sh
rc-service visitor stop
rm -rf /var/lib/visitor
# copy the old folder to /var/lib/visitor here
chown -R visitor:visitor /var/lib/visitor
chmod -R go-rwx /var/lib/visitor
rc-service visitor start
```

Everything the pages hold comes along in that folder but the certificate, which is uploaded again.

Either way, afterwards: `/healthz` answers `ok`, and Verify on the staff pages says the record is whole.
