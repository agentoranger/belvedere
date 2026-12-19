# Running a kiosk

This is the operator reference. The three setup steps are on the [main page](../README.md), and the design is in [docs/DESIGN.md](../docs/DESIGN.md). The lab's end-to-end test (`scripts/lab/e2e`) covers setup, the update run and its rollback, the removal of the web server settings, and a rebuild from a snapshot.

| File | Description |
| --- | --- |
| `provision/provision.sh` | Provisions an empty Alpine container as a running kiosk. Idempotent. |
| `provision/known_hosts` | The SSH host keys that GitHub publishes. Used only with a deploy key. |
| `update/visitor-update` | The update run: packages, the latest release, the health check and the rollback. |
| `openrc/visitor` | The service script. |
| `openrc/visitor.logrotate` | Log rotation for the service log and the update run log. |
| `caddy/Caddyfile` | The default Caddy configuration. It names no host, so it is identical on every installation. It remains in use until a change is made on the Web Server or TLS Certificate page. |

## Setup

The container settings and the setup commands are on the main page. The container is unprivileged, with nesting disabled and no bind mounts. Its size is determined by the build that runs inside it, not by the service, which uses about 20 MB.

The script's actions are described in "Operations" in the design. Its last step is the first update run, which builds and starts the latest release of the repository the clone came from; the script then prints the result of that run. If the run fails, the script prints the end of `/var/log/visitor-update.log` and stops. Resolve the cause and run the script again. Running it again changes nothing.

Until the initial password is changed at the first sign-in, `/healthz` and every Administrator page report that the default password is still in use.

### Seed files

Seed files are optional. To have an installation fully configured before the first sign-in, place any of the following files in `/root/visitor-seed` in the container before running the script (or pass another folder as the script's argument), and delete the folder afterwards:

| File | Content |
| --- | --- |
| `cert.pem`, `key.pem` | The certificate for the kiosk's hostname, followed by its chain, and its private key. The script verifies that the two form a key pair before replacing anything. |
| `visitor.env` | `VISITOR_BASE_URL`, `VISITOR_SITES` and `VISITOR_RETENTION_DAYS`, one `KEY=value` per line, as described in "Configuration" in the design. Values are used literally: no quotes, and no expansion. The service applies each value once, and only to a setting that an Administrator has not yet set. After that, these settings are changed on the Sites and Settings pages. The time zone of the first site becomes the container's time zone. |
| `repository` | The URL of the repository to follow, on one line, if it differs from the repository the script was cloned from. |
| `deploy_key`, `known_hosts` | For a private repository; see below. |

An example of `visitor.env`. `VISITOR_BASE_URL` is the HTTPS address without a path. `VISITOR_SITES` is a list of `code=time zone`, separated by commas and without spaces: a code is 2 to 8 capital letters or digits, and a time zone is a name from the time zone database. `VISITOR_RETENTION_DAYS` is a whole number of days. The script stops if the time zone of the first site is unknown. Any other value that cannot be applied is reported in the service log and stops nothing.

```
VISITOR_BASE_URL=https://visitor.example.com
VISITOR_SITES=HQ=America/New_York,LAB=Europe/Vienna
VISITOR_RETENTION_DAYS=365
```

### A private repository

A kiosk reads a public repository over HTTPS without credentials. To follow a private fork on GitHub, add a read-only deploy key to the fork and place three files in the seed folder: `repository` with the SSH address (`git@github.com:<owner>/<name>.git`), `deploy_key` with the private key, and, for a host other than GitHub, `known_hosts` with that host's key. No release changes the host keys afterwards: if the host replaces its key, the fetch fails until the new key is written to `/etc/visitor/known_hosts` by hand. The container cannot clone a private repository before it has the key, so copy the repository's `deploy/` folder into the container instead (as an archive with `pct push`, or from a clone made elsewhere) and run `sh deploy/provision/provision.sh` from there.

## Scheduled tasks

- **Every minute**, from root's crontab: `visitor system`, the root job (the only part of the binary that runs as root). It applies the changes an Administrator requested on the Web Server, TLS Certificate and Updates pages, reverts a change that Caddy rejects, after which the service does not respond, or whose served certificate and TLS settings do not match what was asked for, or that no browser confirmed within three minutes where a confirmation was needed, and starts the update run when it is due. It continues to watch for requests for the rest of the minute, so a change requested on a page starts within seconds. It returns its results to the pages through `/var/lib/visitor-update/system.json`.
- **Daily after 02:00** in the container's time zone, plus a random delay of up to 30 minutes, unless the Updates page specifies other days, another start time, another delay, or disables automatic updates: `visitor-update`, whose steps are described in "Update run" in the design. It upgrades the packages, builds the highest release tag on `main` that is newer than the running release, switches to it, and requests `/healthz` through Caddy. A release that fails the health check is rolled back, and its tag is recorded in `/var/lib/visitor-update/failed` and not attempted again. The exception: if the previously running release also fails the same check, the cause is likely a system package, so the run reports this and stops. If the Go package changed and there is no newer release, the running release is rebuilt.
- **The result** is written to `/var/lib/visitor-update/status`: the time, a few notes, and an `update_failed` line while that alert is raised. Only an update run raises or clears it. The root job raises `certificate_expiring` and `tls_failed` itself, through its result file, within a minute of the cause. The service reads the file every minute and shows the alerts in `/healthz` and on every Administrator's page. The step-by-step output of a run is in `/var/lib/visitor-update/log`. This file holds one run (the current or the most recent), and the Updates page displays it as it is written.

To start an update immediately, select Update now on the Updates page, or run `/etc/periodic/daily/visitor-update --now`. To check for newer packages and a newer release without changing anything, select Check for updates on the same page, or run the script with `--check`. The script's exit status is 0 for a run that reached its end, 1 for a run that a step stopped, 2 for an unknown argument, and 75 for a run that waited five minutes for another run to end and did nothing.

The schedule is read in the container's time zone, which the Updates page shows beside the start time. Provisioning sets it from the first site in `visitor.env`. A container that was set up without that file has no time zone of its own, and its schedule is read in UTC: choose a start time on the Updates page that suits that, or set the time zone. To set it on an installed kiosk, place a `visitor.env` with a `VISITOR_SITES` line in a seed folder and run the provisioning script again, from a new clone as on the main page. The script links `/etc/localtime` to the time zone of the first site in that line, restarts cron and the service, and ends with an update run. Sites that the Sites page already has do not change.

## File locations

| Path | Description |
| --- | --- |
| `/usr/local/lib/visitor/<tag>-<commit>-<go version>/` | A release: the binary, and the four files of this folder that the system uses |
| `/usr/local/lib/visitor/current` | A link to the running release. Only the update run changes it. |
| `/usr/local/bin/visitor`, `/etc/init.d/visitor`, `/etc/caddy/Caddyfile`, `/etc/logrotate.d/visitor`, `/etc/periodic/daily/visitor-update` | Links into `current`, created once during provisioning |
| `/etc/visitor/` | The certificate and its private key (`tls/`), the repository address, the settings file, the SSH host keys of the repository's host (`known_hosts`), the deploy key if one was provided, and in `web/` the web server configuration after it has been changed on a page. In `acme/`, the credentials and settings for certificates from Let's Encrypt, which root writes |
| `/etc/conf.d/caddy` | Written by the root job once the web server configuration has been changed on a page: it starts Caddy with the configuration in `/etc/visitor/web/` |
| `/var/lib/visitor/` | The database (`visitor.db`), the snapshots (`snapshots/`), the safety copies (`before-*.db`) and the database tuning (`database.json`). One folder of settings, with their secrets, for each of the backups (`backup/`), the sign-in sources (`auth/`), the Microsoft 365 registration and its private key (`m365/`), email and the SMTP password (`mail/`), and auditing (`audit/`). In `system/` the requests from the pages to the root job, and in `media/` the uploaded logo and background. This is the only folder that needs to be preserved. |
| `/var/lib/visitor-update/` | The fetched repository, the status file, the output of the last run, the list of failed releases, while a release is being verified the file `pending`, and the root job's responses to the pages |
| `/var/lib/visitor-acme/` | The home of the user `visitor-acme`, only where certificates from Let's Encrypt were turned on: the ACME account, the certificates of tests (`staging/`) and orders (`production/`), and the last run's result |
| `/var/lib/visitor-acme-http/` | The HTTP-01 challenge files the ACME client writes during an order and Caddy serves at port 80, only where certificates from Let's Encrypt were turned on |
| `/var/log/` | `visitor/visitor.log`, the service log in JSON lines, written by the supervisor and not writable by the service; `visitor-update.log`, the output of every update run; `caddy/caddy.log`, Caddy's own log, which holds no request, not even one that failed |

## The kiosk does not answer

The tablets and the staff pages get no page, or an error from the web server. Enter the container from the Proxmox host with `pct enter <id>`, and look in this order:

```sh
rc-service caddy status                    # the web server
rc-service visitor status                  # the service
curl --insecure https://localhost/healthz  # the service, through the web server
tail -n 20 /var/log/visitor/visitor.log    # the service log
tail -n 20 /var/log/caddy/caddy.log        # the web server's own log
cat /var/lib/visitor-update/status         # the last update run: its time, its notes, its alerts
tail -n 40 /var/lib/visitor-update/log     # the output of that run
```

Where the web server is restricted to hostnames on the Web Server page, it does not answer `localhost`: use the name in `/etc/visitor/web/host` and add `--connect-to '::127.0.0.1:'` to the `curl` command.

| Finding | Next step |
| --- | --- |
| The service log ends with `the service stopped` and an error about the database | "Recover from a database that cannot be opened" |
| The service has not answered since an update run switched to a new release | The manual rollback under "Recover from a failed release" |
| The status file says `A system package is the likely cause.` | Neither the new release nor the previous one passed the health check after the packages were upgraded, and the run stopped. Repair the package, or wait for its fix, and then run `/etc/periodic/daily/visitor-update --now`. |
| Both are started, and the web server answers the container but not the network | "Recover from a web server lockout" |
| The container was moved to another host, and neither the service nor the root job starts | "Move the container to another host" |

## Recover from a failed release

The staff pages show `update_failed`, the kiosk runs the previous release, and the status file names the failed tag. To resolve it, publish a new release with a higher tag: the next run builds it, and the alert clears. To retry the same tag, for example after a package turned out to be the cause, remove its line from `/var/lib/visitor-update/failed` and run the update.

To roll back to the previous release manually:

```sh
cd /usr/local/lib/visitor
ls                                    # the running release and the one before it
ln -sfn <the older folder> current.new && mv -Tf current.new current
rc-service visitor restart && rc-service caddy restart
```

The next run updates to the newer release again unless that release is recorded in `failed`. To hold it back, add the line `<tag> <go version>` to `failed`, with the values from the release folder's name. A release held back this way counts as a failed release: every update run raises `update_failed` for as long as it is the newest release, until a higher release is installed or the line is removed.

Where every update run stops at `Fetching the repository` with an error about the copy itself, such as `bad object refs/heads/main`, a fetch was cut short by a power failure. Remove `/var/lib/visitor-update/repo.git` and run `/etc/periodic/daily/visitor-update --now`: the run makes the copy again.

## Move the container to another host

On x86-64, a release is built for the processor of the host it was built on, and its folder name ends with the microarchitecture level (`+v3`). On a host whose processor supports only a lower level, neither the service nor the root job starts. The daily job detects this and rebuilds the release within one day. Likewise, if an update run is cut short after switching to a new release, by a power failure or a kill, the next run, at the latest the daily job, finishes its health check and rolls back if needed. It does only that: it upgrades no package and installs no newer release. To rebuild immediately, start the daily job by hand:

```sh
/etc/periodic/daily/visitor-update
```

With `--now`, the run rebuilds as well, and also upgrades the packages and installs a newer release, as Update now does.

## Recover Administrator access

Local accounts can always sign in, regardless of the settings on the Authentication page and of whether Entra ID or Active Directory respond. This procedure is for the case in which the password or the two-factor authentication of the last local Administrator is lost. As root in the container, run:

```sh
touch /var/lib/visitor/reset-admin
rc-service visitor restart
```

At startup, the service restores the `admin` account to its initial state: enabled, an Administrator, the password `password`, and no two-factor authentication. It deletes the file and records the reset in the log. Sign in and change the password immediately: until it is changed, `/healthz` reports `default_password`.

## Renew the certificate

Import the certificate on the TLS Certificate page, using the files that the certificate authority or Windows provided (PEM, DER or PFX, with its password if it has one). The root job validates the certificate against its private key, its validity dates and its names, installs it and restarts Caddy within seconds. If the certificate is rejected or Caddy does not accept it, nothing is changed. The page can also generate the private key and the CSR, so that only the certificate the certificate authority issues needs to be imported.

To renew manually, as root: replace the two files in `/etc/visitor/tls/` (owner `root:caddy`, mode 0640) and run `rc-service caddy restart`. Caddy's admin endpoint is disabled, so a reload is not possible; the restart takes less than a second. `certificate_expiring` clears within a minute.

## Certificates from Let's Encrypt

A kiosk whose hostname is in a public DNS domain can have its certificate from Let's Encrypt, issued and renewed by the kiosk itself. The private CA, the CSR and the import stay as they are, and the certificate in force stays until one from Let's Encrypt replaces it. The CA must see that the kiosk controls the name, by one of three methods, chosen on the TLS Certificate page:

| Method | How the CA checks the name | Needs |
| --- | --- | --- |
| DNS (DNS-01), the default | A TXT record that the kiosk writes for each order, through a DNS provider | The provider's credentials, written by root. The kiosk makes outbound connections only. |
| HTTP (HTTP-01) | A file the CA fetches from the kiosk at port 80 | The hostname's address record pointing at the kiosk, port 80 open on the Web Server page and reachable from the internet. |
| Persistent DNS record (DNS-PERSIST-01), preview | One TXT record, published once, that names the kiosk's account with the CA | Nothing in the container. A draft standard: Let's Encrypt offers it in its staging environment only, so an order fails until it is offered in production. |

TLS-ALPN-01, the fourth method, is not offered: Caddy holds port 443, and the CA would have to reach it from the internet.

**In the container**, as root, the files in `/etc/visitor/acme/`. Each one is optional, and only the method chosen reads its own:

| File | What it holds |
| --- | --- |
| `<provider>.env` | DNS-01: the credentials of the DNS provider chosen on the page, as lego names them, one `NAME=value` per line. The file is named after the provider's code, such as `cloudflare.env` or `dnsupdate.env`. |
| `*.key` | A key file a provider's variable names by its path, such as a TSIG key. |
| `eab.key` | An external account binding, for a CA that demands one: `KID=` its key identifier and `HMAC=` its MAC key. Let's Encrypt does not. |
| `acme.conf` | Settings for another CA than Let's Encrypt, and the resolvers (below). |

Write the secrets readable by root only (`chmod 600`). Within a minute the root job makes each `.env` and `.key` file readable by the group `visitor-acme` as well (mode 0640), and refuses one that every user can read, or a link. A `.env` file may not set `PATH`, `HOME`, `LD_*` or `LEGO_*`. The page names a file that is missing or cannot be used, and, for a provider, the variables it needs, as `lego dnshelp --code <provider>` lists them. Neither the page, nor the logs, nor the job file the ACME user reads ever holds a value of these files: lego gets them in its environment.

| Setting in `acme.conf` | Meaning |
| --- | --- |
| `RESOLVERS` | Resolvers for the checks' and lego's queries, separated by spaces, as `host:port`. Default: the container's own. |
| `DIRECTORY`, `STAGING`, `CAA`, `TRUST`, `ROOTS` | Another ACME CA than Let's Encrypt: its directory and the one for tests (`https://` only), its domain for CAA records, and the names of two PEM files beside `acme.conf`, the CAs that its directory's certificate chains to and the roots an issued certificate must chain to. Leave them out for Let's Encrypt. |

### DNS-01 through RFC 2136

Every DNS provider that lego supports is listed on the page, each with its own variables (see lego's documentation of the provider). Only `dnsupdate`, lego's RFC 2136 provider, is tested in the lab here; it works with any name server that accepts updates signed with a TSIG key (BIND, Knot, PowerDNS, and providers that offer RFC 2136), and its key can be kept to TXT records in one small zone:

1. Create a zone that exists only for validation, such as `acme.example.net`. Windows DNS signs updates only with GSS-TSIG, which this setup does not use: delegate the zone to one of the others.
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
4. In the container:

   ```sh
   mkdir -p /etc/visitor/acme
   install -m 600 tsig.key /etc/visitor/acme/tsig.key
   cat > /etc/visitor/acme/dnsupdate.env <<'EOF'
   DNSUPDATE_NAMESERVER=ns1.example.net:53
   DNSUPDATE_TSIG_FILE=/etc/visitor/acme/tsig.key
   EOF
   chmod 600 /etc/visitor/acme/dnsupdate.env
   ```

   `DNSUPDATE_NAMESERVER` is the validation zone's primary name server, which takes the updates.

### HTTP-01

Point the hostname's A or AAAA record at the address where port 80 of the kiosk is reached from the internet, and keep port 80 on the Web Server page at its default, which redirects to HTTPS. Caddy serves the CA's challenge files from `/var/lib/visitor-acme-http/` and redirects every other request. Nothing needs to be written in the container.

### DNS-PERSIST-01 (preview)

Save and test shows a TXT record on the page, at `_validation-persist.<hostname>`, that names the CA and the kiosk's account. Publish it in the hostname's zone and leave it there: the CA checks it at every order, and the kiosk writes no DNS. The test's account is the staging environment's, and the first order shows a second record for the production account: publish both. Anyone who can use that account can have the name validated, so the record is removed when the kiosk stops using Let's Encrypt.

### On the TLS Certificate page

Under Let's Encrypt: enter the hostname, optionally a contact address for the CA's account, choose the method and, for DNS-01, the provider, choose the key type, and select Save and test. The list of providers is complete once a hostname is saved and the client installed. The first test checks the hostname, the credentials, what the method needs (the challenge name and the name server for `dnsupdate`, the address for HTTP-01), CAA, and the CA, and stops at the CA's subscriber agreement: read it, accept it, and select Save and test again. That test orders a certificate from the CA's staging environment, which no browser trusts and which is never installed. Once it has passed, Turn on orders the real certificate, which is installed within a minute or two, through the same checks and confirmation as an imported one. From then on the kiosk renews it by itself. A change of method or provider is tested again before the next order. Every certificate Let's Encrypt issues is published in the public Certificate Transparency logs, with its hostname.

If the domain has CAA records, add `0 issue "letsencrypt.org"` for the hostname or the domain. A record with `validationmethods` must name the method chosen.

| On the page | Meaning |
| --- | --- |
| Renew when due | Asks at once whether a renewal is due, and renews if it is. At most once in ten minutes. |
| Pause | Stops the daily renewal and keeps everything else. The certificate stays in force until it expires. |
| Turn off | Clears the choices and removes the `lego` package. The certificate in force stays until another replaces it. The client's account and certificates stay in `/var/lib/visitor-acme/`. |

### When it does not work

The page names the step of the last test or order that failed, and what the CA or the name server said.

| Finding | Next step |
| --- | --- |
| Not configured, or a credential file refused | Write the file the page names, readable by root only. |
| A line of `acme.conf` refused | Only the six settings are allowed, and a file name, never a path, for `TRUST` and `ROOTS`. |
| Credentials failed | A line of the file sets nothing, or a variable it may not set; the page names the line. `eab.key` must set `KID` and `HMAC`. |
| Challenge name failed | A TXT record that the kiosk did not write is at the challenge name: another client may be validating the same name. Remove it. |
| Name server failed | The name server does not answer for the zone with authority. Check `DNSUPDATE_NAMESERVER` and the firewall for TCP and UDP 53. |
| Address failed | The hostname has no A or AAAA record. HTTP-01 needs one, pointing at the kiosk. |
| CAA failed | A CAA record of the domain allows other CAs and not this one, or not by the method chosen. |
| Certificate authority failed | The container cannot reach the CA over HTTPS, the agreement changed (accept it again), or the container's clock is more than five minutes off. |
| The order fails after the checks passed | DNS-01: usually the provider refused the update (for RFC 2136, `REFUSED` or `NOTAUTH`: the key's name or secret differs from the name server's, or its policy does not allow TXT in the zone), or the client waited a minute in vain for the record at the zone's name servers, which it reaches by their host names through the container's resolver. HTTP-01: the CA could not reach port 80 at the hostname's address. DNS-PERSIST-01: the record is not published yet, or the CA does not offer the method. |
| `acme_failed` | Orders have failed for a day, or a certificate from the CA failed the root job's checks and is retried every hour. The certificate in force is unchanged. |

To see a run in full, as root: `cat /var/lib/visitor-acme/result.json`. lego's own folders are `/var/lib/visitor-acme/staging/` and `production/`. Neither holds a credential, and the page and the logs never show one.

### Restore onto another host

A snapshot does not contain the Let's Encrypt settings, and neither does a copy of `/var/lib/visitor/` contain the files of `/etc/visitor/acme/` or the client's account. On the new container, write those files again as above. With the data directory copied from the old disk, the page keeps its choices; open the TLS Certificate page and select Save and test, because the new container has not tested them, and orders wait until it has. From a snapshot, enter them again. The new container registers its own account with the CA, so DNS-PERSIST-01 needs its records published again; the old container's certificate can still be used meanwhile by importing it. Before the old container is discarded, turn it off there, or revoke its credentials with the DNS provider, so that two kiosks never renew the same name.

To stop using Let's Encrypt for good, select Turn off, remove the CNAME or the persistent records and the credentials from the DNS provider, and remove `/etc/visitor/acme/` and `/var/lib/visitor-acme/` from the container. Revoking a certificate is never done by the kiosk: if its key was exposed, revoke it with the CA's own tools.

## Recover from a web server lockout

The Web Server page accepts a hostname restriction only from a browser that opened the page under one of the listed hostnames, and the root job reverts a change after which the service does not respond. A change that refuses connections the previous settings accepted, or that serves a self-signed certificate or one from another authority, must be confirmed on the page within three minutes from a browser that reached the new settings, or the root job restores the previous settings by itself. If the settings still block access on the network, run as root in the container: `rm /var/lib/visitor/system/request.json`. Within one minute the defaults are restored without waiting for a confirmation: every hostname is accepted, only TLS 1.3 is enabled, port 80 redirects to HTTPS, FIPS mode is off, and the default update schedule applies.

## Recover from a database that cannot be opened

The service opens `/var/lib/visitor/visitor.db` at every start. If it cannot open or read the file, the start ends with the line `the service stopped` and the error in `/var/log/visitor/visitor.log`, and the supervisor starts the service again two seconds later. No page is served meanwhile, so Restore on the Backups page cannot be reached.

Replace the database with the newest snapshot, as described under "Put a database file in place by hand" below. The snapshots are in `/var/lib/visitor/snapshots/`, one file per weekday, and the backup destination holds the same files. Visits after the snapshot are lost. Every other file in `/var/lib/visitor/` stays as it is, so no page has to be configured again. Without a snapshot, the procedure ends after its `mv` command and the service is started: it creates an empty database, as on a new installation, with the initial account. Keep the files that were moved aside in that case: they are the only copy of the visit log.

### Put a database file in place by hand

This procedure covers three cases: a database that cannot be opened, a snapshot that exceeds the 64 MB that Restore on the Backups page accepts, and a safety copy. The service saves the database as `before-migration.db`, `before-restore.db` or `before-reset.db` in `/var/lib/visitor/` before it migrates, restores over or resets it, and deletes each copy after seven days. Until then, a restore or a reset that was a mistake is undone by putting its copy back. As root in the container:

```sh
rc-service visitor stop
mkdir -p /root/replaced
mv /var/lib/visitor/visitor.db* /root/replaced/
cp <the snapshot or the safety copy> /var/lib/visitor/visitor.db
chown visitor:visitor /var/lib/visitor/visitor.db
chmod 600 /var/lib/visitor/visitor.db
rc-service visitor start
```

The `mv` command moves the replaced database out together with the files SQLite may keep beside it (`visitor.db-wal`, `visitor.db-shm`): a write-ahead log left beside a database it does not belong to damages that database. A safety copy of a database that could not be read may have its own write-ahead log beside it, as `before-restore.db-wal` or `before-reset.db-wal`. The two belong together, so copy that file to `visitor.db-wal` as well, with the same owner and mode.

The service starts with the file as it is. Unlike Restore on the Backups page, this procedure checks nothing beforehand, adds no `restore` event to the visit log, and keeps nothing of the replaced database: the users, the settings and the tablets are those of the file. A tablet that was revoked after a snapshot was taken is enrolled again, so revoke it again on the Kiosks page. Afterwards, check `/healthz` and Verify as described at the end of "Rebuild a kiosk", and delete `/root/replaced` once it is no longer needed: it holds guests' details that no retention purge reaches.

## Rebuild a kiosk

The container is disposable. The only data it holds that exists nowhere else is in `/var/lib/visitor/`.

**From a backup.** Set up a new container as described above, with the same hostname. Sign in with the new installation's initial account, change its password, and open Backups. Under Restore, select the latest `visitor-<weekday>.db` from the backup destination as the snapshot file and select Restore database. The service restarts with the restored database: the visits up to the snapshot are restored, with the sites and settings, the tablets remain enrolled, and verification on the Visit Log Integrity page succeeds. Visits after the snapshot are lost. User accounts are restored from the snapshot with their passwords, two-factor authentication and sites, so sign in again with one of them.

Restore accepts a file of at most 64 MB. A larger snapshot is put in place by hand: copy it into the new container (on the Proxmox host, `pct push <id> <file> /root/<file>`) and follow "Put a database file in place by hand" above, in place of the sign-in and the upload.

A snapshot holds the database and nothing else. Configure the following again. No alert reports any of them as missing, because a feature without its settings file is disabled:

| Page | Configure again |
| --- | --- |
| TLS Certificate | The certificate: import it again. For Let's Encrypt, the files of `/etc/visitor/acme/` as root, then Save and test ("Restore onto another host" above). |
| Appearance | The logo and the background: upload them again. |
| Backups | The schedule and the destination. For SSH, install the new container's public key on the target. For SMB, enter the password. |
| Microsoft 365 | Only if Entra ID, email through Microsoft 365, Teams notifications or the SharePoint visitor log was in use: the cloud and the two IDs, and a new certificate, uploaded to the app registration ("After a rebuild" in [docs/MICROSOFT365.md](../docs/MICROSOFT365.md)). |
| Authentication | Require two-factor authentication, also on an installation with local accounts only. Entra ID and Active Directory, each with its groups, the suggestion group of each site, and the bind password. |
| Notifications | The delivery method, the From address, the alert email address, the SMTP server with its password, and Teams notifications. |
| Auditing | The syslog collector and the SharePoint visitor log. |
| Web Server, Updates, Database | Every value that differed from its default. |

**From the old disk.** If the old disk is still readable, no data is lost. Stop the old service if it is running and copy `/var/lib/visitor/` from it (from the Proxmox host if the container does not start: `pct mount <id>` mounts its disk under `/var/lib/lxc/<id>/rootfs`). Set up the new container, and then run:

```sh
rc-service visitor stop
rm -rf /var/lib/visitor
# copy the old folder to /var/lib/visitor here
chown -R visitor:visitor /var/lib/visitor
chmod -R go-rwx /var/lib/visitor
rc-service visitor start
```

The folder contains all settings configured on the pages except the certificate, which must be uploaded again.

In both cases, verify afterwards that `/healthz` responds with the status `ok` (`degraded` means that an alert is raised, and `alerts` names it) and that Verify on the Visit Log Integrity page reports that the visit log is intact.
