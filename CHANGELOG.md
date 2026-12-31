# Changelog

What each release changed, for whoever runs a kiosk. The newest release is first. A kiosk moves to a release by itself on its next update run, or at once with Update now on the Updates page.

## v0.36.0 (2026-12-30)

This release lets the Web Server page disable HTTP/1.1 or HTTP/2, accepts more picture formats for the logo and the background, and marks unsaved changes on the tabs of the staff pages. No action is required.

**Database migration:** None

### What's new

- **HTTP versions:** The HTTP section of the Web Server page lists HTTP/1.1, HTTP/2, and HTTP/3 under HTTP Versions. HTTP/1.1 or HTTP/2 can be disabled, but not both: a browser connects over HTTP/3 only after one of them advertised it. With HTTP/1.1 disabled, a client that offers HTTP/1.1 alone connects and receives no answer. With HTTP/2 disabled, a client that offers HTTP/2 alone cannot connect. Port 80 answers over HTTP/1.1 in every case. The verification proves each enabled version, and that a disabled one is not answered.
- **Picture formats:** A logo can be a JPEG or a WebP, in addition to PNG, SVG, and GIF. A background can be a WebP, in addition to PNG, JPEG, GIF, MP4, and WebM.
- **Tabs:** The address names the selected tab of the Web Server and TLS Certificate pages, for example `/admin/web#view=tls`, so a reload opens on that tab and a link leads to it. A tab displays a dot after its name while its section holds unsaved changes.
- **Time left to confirm:** The notice that asks to confirm a change counts down the time left. Without JavaScript it names the time by which to confirm, as before.

### Changes

- Disabling HTTP/1.1 or HTTP/2 must be confirmed within 3 minutes, like every change that refuses what the active settings accept. A reverse proxy or a monitoring client that speaks one HTTP version alone loses its connection when that version is disabled.
- Once HTTP/1.1 or HTTP/2 is disabled, a rollback to v0.35.0 applies no setting and starts no update run until this release is installed again or `/var/lib/visitor/system/request.json` is removed.
- While FIPS 140-3 mode is selected as Required, the Web Server page disables the key exchange groups and cipher suites that the mode refuses, as it does under a post-quantum mode, and they are saved as not selected. One line under a refused option names the mode: "Unsupported by the post-quantum configuration.", "Unsupported by the FIPS configuration.", or "Unsupported by the post-quantum and FIPS configuration.". Without JavaScript the options remain enabled, and the server refuses the selection with its reason, as before.
- Renamed on the staff pages: the FIPS 140-3 mode setting Required (was Enforced), Admin for the staff pages' audience (was Administration) in Admin Access, Admin hostnames, Admin networks, and Separate Admin and Kiosk hostnames, and HTTP/3 under HTTP Versions (was Enable HTTP/3).
- The confirmation notice reads "Select Confirm within" and the time left. The notice after Generate CSR reads "Successfully generated the CSR.". The forms that replace the certificate no longer display the notes about the private key and about hostnames that were trusted before.
- On the TLS Certificate page, a signing request's Organization stands under its hostnames.
- Layout corrections on the staff pages: a list of facts stands beside a form's fields and no longer wraps its values, the notes under a group of fields are spaced as one block, and a value in the code font, such as the negotiated TLS parameters, stands on the line of the values beside it.
- A kiosk on v0.34.0 that updates directly to this release also takes the changes and the required actions of v0.35.0.

## v0.35.0 (2026-12-30)

This release sets up Let's Encrypt on the TLS Certificate page, credentials included, adds settings for networks, hostnames, client certificates, port 80, and HSTS to the Web Server page, and gives the staff pages one layout. A kiosk that uses Let's Encrypt with DNS-01 validation requires an action.

**Database migration:** None

### What's new

- **Let's Encrypt without a terminal:** The TLS Certificate page sets up certificates from Let's Encrypt in one form: the hostname, the validation method, the DNS provider, and the key algorithm. The form lists every DNS provider that the ACME client lego supports, except `exec`, and shows a field for each variable of the selected provider. Get certificate displays the CA's subscriber agreement, or states that the CA names none, then tests the settings with the staging environment, orders the certificate, and installs it. A list under the buttons follows the test, the order, and the installation step by step. After a failed order it states when the next attempt is made, and Check renewal orders at once. A saved value of a provider's variable is never displayed again: its field shows asterisks, and in the reason of a failed step a value of 6 characters or more reads as its variable's name in brackets.
- **Key algorithms:** The three forms that create a certificate (Let's Encrypt, signing request, self-signed) offer ECDSA (NIST P-256), which is the default, ECDSA (NIST P-384), RSA (2048-bit), RSA (3072-bit), and RSA (4096-bit). Previously, the first two offered ECDSA P-256 and RSA 3072, and a self-signed certificate was always ECDSA P-256.
- **Network access:** The Web Server page restricts the staff pages (Administration Access) and the kiosk (Kiosk Access) each to up to 32 addresses and CIDR ranges. A request from another network receives 403 from the web server. Up to 32 trusted proxies name the client's address behind a reverse proxy or load balancer. The web server listens on all addresses, on IPv4 only, on IPv6 only, or on up to 16 selected addresses of the server.
- **Separate hostnames:** Each listed hostname can serve the staff pages alone or the kiosk alone. An Administration hostname answers the kiosk's paths with 404, and a Kiosk hostname answers the staff pages with 404.
- **Client certificates:** The web server can ask for a client certificate (Optional) or refuse a connection without one (Required), for all hostnames or for the Administration and the Kiosk hostnames each. Up to 8 trusted CA certificates are pasted as PEM text. A client certificate adds to sign-in and enrollment and replaces neither. No revocation list is checked.
- **Port 80, HSTS, and the TLS server name:** Port 80 redirects to HTTPS (default), answers ACME challenges only, or is disabled. The `Strict-Transport-Security` header is a setting: enabled or disabled, a max age from 1 hour to 2 years, and Include subdomains. Disabled sends `max-age=0`. Require matching TLS server name refuses a request whose Host header is not the server name of its TLS connection, with 421.
- **Verification and Overview:** The Verification card of the Web Server page gains Verify now and Refresh capabilities, and displays the counts of TLS handshakes and HTTP requests of the last proof. The page opens on an Overview of the active settings: the certificate with its fingerprint, the result for HTTP/3, the FIPS 140-3 module with a link to its CMVP certificate, and one group for each section. View configuration and the recovery instructions are on the Overview.
- **One layout for the staff pages:** A settings form is titled cards side by side with one Save bar. A part of a form that belongs to one choice is displayed only while that choice is selected, and keeps its saved values: the time of a daily backup, the SSH and SMB fields, the SMTP server, the custom endpoints of a cloud. The Web Server and TLS Certificate pages display one section at a time under tabs. Status cards hold their buttons in the line of their title. Help texts, notices, and problems use one vocabulary: Enabled and Disabled, active, retained, selected, displayed.

### Changes

- The update installs Alpine's package `lego` (about 73 MB) and creates the user `visitor-acme` on every kiosk within its first minute, with or without Let's Encrypt, and Disable Let's Encrypt no longer removes them. Previously, both were installed only while Let's Encrypt was enabled. A kiosk that cannot reach Alpine's package repository states the reason on the TLS Certificate page and lists no DNS providers.
- The DNS provider's credentials are entered on the TLS Certificate page and kept in `/var/lib/visitor/system/acme-credentials.json`, readable by the service user alone. The root job writes them to `/etc/visitor/acme/<provider>.env` and removes that file for every other provider. Previously, root wrote the file by hand. See "Required actions".
- A kiosk with Let's Encrypt and the key RSA 3072 continues to renew without an action. Its key is named RSA (3072-bit), and its next order is a new certificate instead of a renewal.
- The kiosk no longer checks the hostname's address records, its CAA records, and the name server's authority before an order. The test order reports these faults in the CA's own words. `CAA=` in `acme.conf` is refused as an unknown setting.
- After the update, the root job generates the web server's configuration again and restarts the web server once more within the first minute.
- A new installation sends `Strict-Transport-Security` for one year without subdomains. An installation that an earlier release set up continues to send two years with subdomains until the setting is saved.
- The new settings have the safeguards of the hostname restriction. The Administration networks are accepted only from a browser whose address is in the list, separate hostnames only from a browser that opened the page under an Administration hostname, and a required server name only from one that opened it under a hostname. A change that refuses what the active settings accept must be confirmed within 3 minutes, as before, or the previous settings are restored.
- Once a setting of this release is saved, a rollback to v0.34.0 applies no setting and starts no update run until this release is installed again or `/var/lib/visitor/system/request.json` is removed. This holds for every setting listed under "What's new", for an IPv6 address among the hostnames, for a key algorithm other than ECDSA (NIST P-256), and for Let's Encrypt enabled at a CA that names no subscriber agreement.
- Under Required, `/healthz` on a hostname that requires client certificates requires one as well. The container's own health check asks `https://localhost`.
- The TLS Certificate page displays "The certificate names no OCSP responder." for a certificate without one, as Let's Encrypt has issued since 2025, and no longer reports it as a fault. The certificate chain is displayed with arrows.
- Renamed on the staff pages: the Let's Encrypt buttons Check renewal (was Renew when due) and Disable Let's Encrypt (was Turn off), which reads Delete Let's Encrypt settings while the status is Disabled, the FIPS 140-3 mode settings Disabled and Enforced (were Off and Required), the Let's Encrypt status Enabled, Disabled, Paused, and In progress (were On, Off, Paused, and Running), Validity Period (was Valid until), Fingerprint (was SHA-256 Fingerprint), Lines queued (was Lines waiting), and Agreement Heading (was Kiosk Heading). Key algorithms and groups are named in full: ECDSA (NIST P-256), RSA (3072-bit), X25519 + ML-KEM-768.
- An installation updates to this release from v0.34.0 only. This release reads no file, state, or stored account identifier of an earlier release.

### Required actions

An action is required in the following cases:

- **The kiosk uses Let's Encrypt with DNS (DNS-01) validation:** Within its first minute, the update removes the file `/etc/visitor/acme/<provider>.env` that root wrote. On the TLS Certificate page, enter the DNS provider's credentials (for `dnsupdate`: the name server, and the name, secret, and algorithm of the TSIG key) and select Save and test. Until then no certificate is ordered or renewed, the active certificate remains, and `acme_failed` is raised after one day. A file `tsig.key` is no longer read ([Certificates from Let's Encrypt](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#certificates-from-lets-encrypt)).
- **The kiosk's Let's Encrypt settings name the DNS provider `exec`:** Nothing is ordered through it, and the TLS Certificate page says so. Select another DNS provider, enter its credentials, and select Save and test.

## v0.34.0 (2026-12-27)

This release replaces the shared first password of new installations with a setup code, displays which addresses the mail server refused, and keeps one full mailbox from delaying other emails.

**Database migration:** None

### What's new

- **Setup code for the first account:** A new installation no longer has a password that everyone knows. Run as root in the container, `visitor system setup` prints a setup code that works once, for 10 minutes, and sets the password of the account `admin` on the page `/admin/setup`, which the staff sign-in page links to. The same command recovers the account if its password or its two-factor authentication is lost. Existing accounts are not changed by the update.
- **Refused email addresses:** If the mail server refuses an email to an address, a banner now directs Administrators to the Notifications page, which lists the refused addresses of the last seven days. The alert code is `mail_refused`. An address leaves the list when an email to it is accepted, when the Notifications page is saved, or after seven days. An arrival is not announced to anyone else in its place.

### Changes

- A reset now asks for a new password for the account `admin`, the only one that remains. Previously, the account had the password `password` afterwards.
- If the session of a user ends while a change of a password or of two-factor authentication, a restore, or a reset is in progress, the change is now refused. Previously, it was still made.
- A full or disabled mailbox (4.2.1 or 4.2.2) now delays only emails to that recipient, which are tried again every five minutes. Previously, it delayed all emails.
- If Microsoft takes a Teams notification but does not confirm it in time, the notification is not sent again. Previously, it was sent again every minute, for up to one hour. `teams_failed` is now also raised after two unconfirmed notifications in a row, and the alert states that notifications may not arrive.
- On the tablet, expected guests whose displayed names are equal now also show their company. Every other name is displayed without it.
- If a Microsoft account has no role or is disabled, the next sign-in in the same browser displays Microsoft's choice of accounts. Previously, Microsoft signed the same account in again without a prompt.
- When a site is removed, its name-suggestion groups on the Authentication page are now deleted as well. Previously, a site that was added later under the same code took them over.

### Required actions

An action is required in the following cases:

- **The account `admin` still has the password `password`:** Change the password now. The update does not change it, and `default_password` is raised until it is changed.
- **Your recovery instructions use the file `reset-admin`:** Replace them with `visitor system setup` ([Recover Administrator access](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#recover-administrator-access)). The file no longer has an effect and is deleted at the next start.
- **A script signs in to a new installation as `admin` with the password `password`:** Have it run `visitor system setup` as root and send the code and a new password to `/admin/setup`.
- **A monitor compares the alert codes in `/healthz` with a fixed list:** Add `mail_refused`.
- **The installation is updated from v0.32.0 or earlier:** The required actions of the releases in between apply as well ([Changelog](https://github.com/agentoranger/belvedere/blob/main/CHANGELOG.md)).
- **The installation runs v0.27.1 or earlier:** Its update runs fail, and it continues to run its current release. Update through v0.29.0 ([Update from v0.27.1 or earlier](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#update-from-v0271-or-earlier)).

## v0.33.0 (2026-12-26)

This release lists the web server's modules on the Updates page, states in the update output why a program was rebuilt, and corrects how the kiosk behaves after a restore, a manual rollback, an outage, or an interrupted task.

**Database migration:** None

### What's new

- **Components on the Updates page:** The section is no longer collapsed and now includes the modules that the web server is built from. Each component is listed with its name, a link to its project, and its version. A version is marked if a newer one is available, if a newer one is held back because the web server cannot be built with it, if its author withdrew it, or if the last update installed it. The marks for newer versions appear after the next update run or update check. After an update from v0.30.0 or earlier, the modules of both programs appear after the next update run.
- **Reason for a rebuild:** The update output now names the program together with each version that is built, started, skipped, or rolled back, and states why a program is rebuilt at the same version, for example `Built Caddy v2.11.9 in 96 seconds (module huandu/xstrings v1.6.12 -> v1.7.0).` The change applies from the second update run.

### Changes

- Each screen on the tablet now ignores taps for its first third of a second. Previously, it ignored them for half a second.
- After a brief network failure, the tablet could state that a guest was still checked out although the check-out had been undone, or not offer Undo. Both are corrected.
- A guest who is checking in when the service restarts for this update, or for a manual rollback from this release, must start the check-in again.
- If Microsoft 365 receives an email but does not confirm it in time, the email is not sent again. Previously, it was sent again every minute, for up to one hour for an arrival and until it was confirmed for an alert. With either delivery method, `mail_failed` is now raised after two unconfirmed emails in a row, and the alert states that emails may not arrive. Each email to Microsoft 365 now has a connection of its own, over HTTP/1.1.
- If a proxy or a web filter rejects a message in place of Microsoft 365, with a page of its own, the message is now sent again, and `mail_failed` or `teams_failed` is raised. Previously, such messages could be dropped without an alert.
- Arrivals in the first minute after a restore are now sent as notifications, and arrivals and check-outs of that minute are written to the SharePoint list. An item in the list whose state says that the visit ended now keeps its state and end time when the visit is closed by staff or at midnight, for example after a restore or a correction made in SharePoint.
- A revoked tablet stays revoked when several backups are restored one after another. If a restore removes an Agreement and another one is published afterwards, a tablet that was offline meanwhile now loads the current Agreement before a guest can accept it. Previously, the visit log could record the new Agreement as accepted although the tablet displayed the removed one.
- A backup that was started with Back up now continues when the page is closed. If it is interrupted by a restart or a power failure, it is reported as failed and, if a schedule is set, repeated one hour after it began. An incomplete SSH key pair is replaced when the settings are saved. Previously, every backup over SSH failed with such a pair.
- A scheduled update that waits for its random delay no longer starts if the schedule is disabled meanwhile, or changed to one that would not have started it. If the container is stopped during the delay, the update now starts later on the same day. Previously, it was skipped until the next scheduled day. The Updates page displays when a waiting update starts.
- If the newest versions of the web server's modules cannot be read, an update check that finds no other update for the web server now fails. Previously, it reported that newer modules were available.
- The Web Server page displays a change that failed with the time at which it failed. If another change is saved before the first is confirmed, the page now states that both are undone unless Confirm is selected in time.
- On the TLS Certificate page, the next attempt with Let's Encrypt is displayed only once a test has passed and no requirement is missing. Until then, Renew when due is refused with the reason.
- A directory sync continues when the page is closed. The SharePoint visitor log now starts as soon as its settings are saved, even if the page is closed at that moment. Closing the page during a verification no longer reports an intact visit log as failed.
- If a site is removed while its suggestion group is read, the names of the group's members are no longer stored.
- The Expected Guests page no longer states that a host is notified in Teams if Teams has rejected notifications to that host.
- A banner on the staff pages now agrees with the page that it refers to. Previously, it could contradict that page for up to one minute.
- While this release is in use, an update run recognizes the build in use also if the link to it was set with a slash at its end, for example after a manual rollback of the web server. v0.31.0 and v0.32.0 do not: when you go back to one of them, set the link without the slash ([Recover from a failed release](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#recover-from-a-failed-release)).

### Required actions

None for an installation set up as described in the README. An action is required in the following cases:

- **The installation is updated from v0.31.0 or earlier:** The required actions of the releases in between apply as well ([Changelog](https://github.com/agentoranger/belvedere/blob/main/CHANGELOG.md)).
- **A monitor reads the field `nda` in `/healthz`:** Adapt it. The field is now a string, the SHA-256 checksum of the current Agreement text, and empty while none is published. Previously, it was a number.
- **A script or a monitoring rule reads the update output (`/var/log/visitor-update.log`) or the status file (`/var/lib/visitor-update/status`):** Adapt it to the changed lines, which are written from the second update run on. Where a line named only the version of Belvedere, the program's name now precedes it, for example `Rolled back to Belvedere v0.33.0.` The lines `Checking for newer modules`, `Fetching the newest modules`, and `The newest modules could not be fetched.` name the program as well. Lines that begin with `Module:` name the module without `github.com/` and what changed, for example `Module: huandu/xstrings v1.6.12 -> v1.7.0`. A module that is new has no previous version, and a version that was withdrawn and has no newer one is followed by `withdrawn by its author`. Update checks now write these lines, too, and so does an update run that then does not build the web server with the newer modules, for example because they failed before. Lines that begin with `Built`, `Rebuild available:`, or `Newer modules available:` can end with the reason in parentheses. `Rebuild available:` no longer names the build of Belvedere after `with`. Lines that begin with `Update:` or `Rebuild:` are new. In the log, a text of more than 60 characters continues on the next line, as before. The status file has it on one line.
- **The installation runs v0.27.1 or earlier:** Its update runs fail, and it continues to run its current release. Update through v0.29.0 ([Update from v0.27.1 or earlier](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#update-from-v0271-or-earlier)).

## v0.32.0 (2026-12-26)

This release adds alerts for a nearly full disk and for an expiring syslog client certificate, records every alert in the service log, and shortens the outage after a move to an older processor.

**Database migration:** None

### What's new

- **Alert for a nearly full disk:** `disk_low` is raised while less than 500 MB of disk space is free. On a full disk, check-ins and sign-ins fail. If the alert is raised, free space, or enlarge the disk on the Proxmox host, for example with `pct resize <id> rootfs +2G`.
- **Alert for the syslog client certificate:** `syslog_certificate_expiring` is raised 30 days before the certificate expires, or in the last fifth of its lifetime if it is valid for less than 150 days. It applies while the service log is forwarded over TLS.
- **Alerts in the service log:** The service log, and with it a syslog server that receives the log, now has a line when an alert is raised (`an alert was raised`, an error) and when it is cleared (`an alert was cleared`). The field `alert` contains the code. After a restart of the service, alerts that still stand are logged again.
- **Repair when the container starts:** A kiosk whose container is moved to a host with an older processor responds again a few minutes after the container starts there. Previously, it took until the daily job at 02:00. The change takes two update runs and applies from the next start of the container.
- **Done button on the tablet:** The last screen of a check-in and of a check-out has a button, Done, that returns to the Welcome screen at once. Without a tap, the screen still closes after 10 seconds.

### Changes

- Each screen on the tablet ignores taps for its first half second. Previously, the second tap of a double tap could act on the next screen, for example accept the agreement before it was read, or check out another guest.
- On the Dashboard, the Site Summary is displayed only to users with several sites. Register guest is now in the Overview.
- The Service Log page and its download leave out the lines that staff pages write when they refresh themselves. To include them, select All under Level. The log file and the syslog server still receive every line. Such a line has the field `refresh`. Lines written before this release do not have it and are always displayed.
- After a user signs out, the next sign-in with Microsoft in the same browser displays Microsoft's choice of accounts. Previously, Microsoft could sign the same account in again without a prompt. Signing out does not end the session with Microsoft.
- While the disk is full, notifications are still sent, and each of them once. Previously, an email about an alert was sent again every minute, and within a day notifications could stop.
- A field on a staff page is no longer partly hidden behind the Save bar while it is edited. In Firefox, the navigation of the staff pages opens at the entry of the current page.
- The setup instructions create the container with a disk of 8 GB. The tested minimum is still 4 GB. To enlarge the disk of an existing container, run `pct resize <id> rootfs 8G` on the Proxmox host.

### Required actions

None for an installation set up as described in the README. An action is required in the following cases:

- **Automatic updates are disabled, and the container may be moved to a host with an older processor:** On the Updates page, select Update now, and select it again when the first run has ended. The second run sets up the repair.
- **A monitor compares the alert codes in `/healthz` with a fixed list:** Add `disk_low` and `syslog_certificate_expiring`.
- **A monitoring rule reports every error in the service log:** It now reports each alert, too. If the alerts already arrive another way, exclude the message `an alert was raised`.
- **The installation runs v0.27.1 or earlier:** Its update runs fail, and it continues to run its current release. Update through v0.29.0 ([Update from v0.27.1 or earlier](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#update-from-v0271-or-earlier)).

## v0.31.0 (2026-12-26)

With this release, each kiosk builds its web server, Caddy, from source instead of using Alpine Linux's package, and the web server can run in FIPS 140-3 mode.

**Database migration:** None

### What's new

- **Web server built from source:** An update run now also builds the newest stable release of Caddy 2, with the newest compatible version of each of its Go modules, whether or not Belvedere has a new release. Corrections in Caddy and its modules no longer wait for Alpine Linux's next Caddy package. The change takes two update runs: the first installs this release, and the next one, by default on the following night, builds and starts the web server. After the first run, the Updates page displays the note `From Alpine's package. An update builds the newest one.` until the new web server runs. The certificate, the web server settings, and the network addresses that a kiosk must reach do not change.
- **FIPS 140-3 mode:** In this mode, the web server runs its validated cryptographic module (Go Cryptographic Module v1.26.0, CMVP certificate #5581) in approved mode and accepts approved algorithms only. The mode is off by default and can be turned on after the second update run: on the Web Server page, select Required under FIPS 140-3 Mode, clear each choice that the page then marks as not allowed, by default X25519 (Curve25519) under Key Exchange, and select Save. After the restart, select Confirm within three minutes, or the previous settings are restored. The mode covers connections to the web server, not those that Belvedere itself makes. Whether the CMVP certificate covers the kiosk's Alpine Linux release, host, and processor is for the organization to determine.

### Changes

- Update runs now restart the web server on most nights, because one or more of its about 150 modules have a new version on most days. Previously, they did so only for a new Alpine Linux package or a changed configuration. A restart interrupts connections for up to three seconds and can end a download in progress.
- The first build of the web server takes about five minutes on two cores, and longer over a slow connection. Later builds take about half as long. The kiosk continues to operate meanwhile. A build starts only with enough free disk space: 2,200 MB for the web server and 800 MB for Belvedere.
- The alert `update_failed` now also covers the web server. It is raised, for example, when the modules cannot be downloaded in time. The next update run then continues the download. A line `Held back` in the update output names a module whose newest version Caddy cannot be built with, and requires no action.
- A new web server that does not serve the installed certificate and the TLS settings in force is rolled back. To return to the previous one by hand, or to hold a version back, see [Recover from a failed release](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#recover-from-a-failed-release).
- The web server uses the validated cryptographic module with FIPS 140-3 mode off, too. The module is older than Go's own cryptography: a correction that Go has made there since the validation reaches the web server only with a later validated module.
- The web server is now `/usr/local/bin/caddy`. The update run removes Alpine's package `caddy` once the kiosk has made two builds of its own.
- Before a manual rollback to v0.30.0 or earlier, a kiosk that runs its own web server must return to Alpine's, with FIPS 140-3 mode off ([Go back to Alpine's web server](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#go-back-to-alpines-web-server)). Recovery from a web server lockout turns the mode off, as it resets every other web server setting ([Recover from a web server lockout](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#recover-from-a-web-server-lockout)).
- The private key of a CSR now stays on the server until the issued certificate is in force, so a certificate that was rejected or not confirmed in time can be imported again.
- On the Expected Guests page, a user principal name or an email address in the Host field now selects the person it belongs to. Previously, it was saved as the host's name, and the person was not notified. Other text with an @ sign is refused.
- If the session has ended, an action on a staff page is now answered with a message that it was not completed. The service log records it with status 401 instead of 303.
- On the Microsoft 365 page, Test connection reports when Microsoft rejects the pending certificate. Previously, it reported success because the active one was accepted. While a certificate is pending, the page no longer offers to generate another.
- Staff pages that refresh themselves keep unsaved changes in a form. The Visits page displays the company under the guest's name. On the tablet, Next on the on-screen keyboard leads to the next field, and a guest finds a name without typing its accents.
- When `/healthz` responds with status 503, the service log now names the cause.
- The operator reference now covers [a full disk](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#the-kiosk-does-not-answer) and [a visit log that fails verification](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#the-visit-log-fails-verification). Replace any copy of its steps to [put a database file in place by hand](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#put-a-database-file-in-place-by-hand): if repeated, the previous steps overwrote the database that was set aside first.

### Required actions

None for an installation set up as described in the README. An action is required in the following cases:

- **Less than 2,200 MB of disk space is free in the container (`df -m /`):** Free space, or enlarge the disk on the Proxmox host, for example with `pct resize <id> rootfs +2G`. Until then, the kiosk keeps its current web server, and update runs raise the alert `update_failed`.
- **Automatic updates are disabled, or the new web server is needed at once:** On the Updates page, select Update now, and select it again when the first run has ended.
- **Change control does not allow unattended installation of new versions of Caddy and its modules:** Before the second update run, disable automatic updates on the Updates page. Then start each update with Update now.
- **The organization's own Go module proxy (`/etc/visitor/goproxy`) offers only selected modules:** Add Caddy (`github.com/caddyserver/caddy/v2`) and its modules. Until then, update runs build no web server and raise the alert `update_failed`.
- **`/etc/init.d/caddy` was changed by hand:** The second update run replaces it. Use `/etc/conf.d/caddy` instead, where a change on the staff pages now keeps other lines.
- **A monitoring, inventory, or scanning tool looks for Alpine's package `caddy` or for `/usr/sbin/caddy`:** Change it to `/usr/local/bin/caddy`. The Updates page lists the version and the SHA-256 checksum under Components, and `/usr/local/lib/caddy/current/inputs` lists the modules.
- **Monitoring raises an alarm after a few seconds without a response:** Allow for the nightly restart, or change the schedule on the Updates page.
- **A monitoring rule counts status 401 in the service log as failed sign-ins:** Limit it to the route `POST /admin/login`. An action after the end of a session now has this status, too.
- **An email filter or a monitoring rule matches the text of an alert:** Three texts have changed. `default_password` now reads `An Administrator account has a temporary password, which must be changed at the next sign-in. See the Users page.` (previously `An Administrator account still has its initial password. It must be changed at the next sign-in.`). The second sentence is now `Select Verify visit log on the Visit Log Integrity page for details.` in `chain_broken`, and `Replace it on the Microsoft 365 page.` in `m365_certificate_expiring`. The alert codes in `/healthz` are unchanged.
- **The installation runs v0.27.1 or earlier:** Its update runs fail, and it continues to run its current release. Update through v0.29.0 ([Update from v0.27.1 or earlier](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#update-from-v0271-or-earlier)).

## v0.30.0 (2026-12-25)

This release adds reliable forwarding of the service log to a syslog server, a Service Log page, and a configurable retention period for logs.

**Database migration:** None

### What's new

- **Syslog forwarding:** Lines written while the service restarts, or while the syslog server is unreachable over TLS or TCP, are delivered afterwards, for as long as the log is kept. Over UDP, lines sent to an unreachable server can be lost. The Auditing page displays the connection, the last line sent, and the number of lines waiting, and sends a test message.
- **Syslog client certificate:** The Auditing page imports a client certificate for syslog servers that require mutual TLS.
- **Service Log page:** Administrators search the service log by date, level, and text, and download it.
- **Log retention:** The Settings page configures how long the service log and the update log are kept, from 30 to 3,650 days. A new installation keeps them for 90 days. An existing installation keeps the service log for two years, as before, and the update log for two years instead of one.

### Changes

- A new installation starts with a retention period of two years for guest details. Existing installations keep their setting.
- After a start, the service responds while the visit log is being verified, so a start no longer takes longer as the visit log grows. In the service log, the number of events and the chain head moved from the line `serving` to the new line `the visit log was verified`.
- When the disk is full, the service continues to respond. Previously it restarted. Log lines written during that time are lost.
- The service log and the update log are rotated daily and compressed one day later. They were rotated weekly and monthly.
- After a manual rollback to v0.29.0, that release keeps only the 104 newest files of the service log and the 12 newest files of the update log. If the log retention period was changed, it also applies no web server change, renews no certificate from Let's Encrypt, and starts no update run ([Recover from a failed release](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#recover-from-a-failed-release)).
- The web server log no longer records a request whose response was interrupted. Such an entry contains the URL, which can include a name searched for on the Visits page. Existing entries remain: to remove them, delete the files in `/var/log/caddy/` as root and restart the web server (`rc-service caddy restart`).
- Web server settings that were rejected or not confirmed are no longer applied again by an update.
- For Let's Encrypt certificates, the ACME client responds to HTTP-01 validation itself, on the loopback address. The folder `/var/lib/visitor-acme-http` is no longer used and can be deleted.
- Forwarded syslog messages contain the time at which the line was written, no process ID, and at most 8,192 bytes.
- The staff pages submit changes made in quick succession in the order in which they were made, and keep an open confirmation unchanged while another action completes. In Firefox, a link selected while a change is being submitted opens its page. Previously, the current page was reloaded instead.
- Repository addresses that contain a password, or a user name over HTTPS or HTTP, are refused.
- The repository no longer contains a copy of the Go modules, which an installation has downloaded for each build since v0.28.0.

### Required actions

None for an installation set up as described in the README. An action is required in four cases:

- **The repository address in `/etc/visitor/repository` contains a password, or a user name over HTTPS or HTTP:** Replace it with an SSH address and a deploy key before or after the update ([A private repository](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#a-private-repository)). Until then, update runs of this release fail and raise the alert `update_failed`. The kiosk continues to operate.
- **A firewall allows the container's outbound connections by hostname:** Allow `storage.googleapis.com` in addition to `proxy.golang.org` and `sum.golang.org`. The Go module proxy redirects large downloads to it.
- **A monitoring rule matches a message about syslog forwarding:** Two messages have a new text. `the syslog collector is not accepting lines, and they wait in the log` replaces `the syslog collector is not accepting lines, and lines are queued`. `lines may be missing here: the log no longer holds the last line that was forwarded` replaces `lines of the log were not forwarded: the collector was away`.
- **The installation runs v0.27.1 or earlier:** Its update runs fail, and it continues to run its current release. Update through v0.29.0 ([Update from v0.27.1 or earlier](https://github.com/agentoranger/belvedere/blob/main/deploy/README.md#update-from-v0271-or-earlier)).

## v0.29.0 (2026-12-24)

This release introduces a component inventory, published security assessments, and a software bill of materials (SBOM).

**Database migration:** None

### What's new

- **Component inventory:** The Updates page displays the installed component versions, the Go dependencies, and the application's SHA-256 checksum.
- **Vulnerability reporting:** Each release includes a security assessment of the application, the web server, and the operating system packages. The [current assessment](https://github.com/agentoranger/belvedere/blob/main/SECURITY.md) is updated between releases.
- **Software bill of materials:** A CycloneDX SBOM, an OpenVEX document, and the complete assessment in JSON are available under the release assets.

### Changes

- Updated `modernc.org/libc` to 1.83.5.
- Added repository and release tag protection checks to the release process.

## v0.28.6 (2026-12-24)

**The staff pages call the text a guest accepts the Agreement, where they said NDA.** The update adds no migration.

### Changed

- **Agreements, Visits, Backups, Integrity, Setup Checklist:** Agreement stands in place of NDA in every heading, note and notice. A visit's record reads "accepted Agreement version 1". The column NDA version of the CSV export and of the SharePoint list keeps its name, so files and lists in use still match.
- **Integrity:** The problems Verify reports about a published text begin with "Agreement version". A log or alert filter that looks for "NDA version" needs the new words.
- **Dashboard:** The link to all visits is a button, View all.

## v0.28.5 (2026-12-24)

**A round on the tests themselves: faults were planted in every line of the code to see which of them no test would notice. Closing those gaps found two defects, both fixed here.** No page shows or does anything else differently. The update adds no migration.

### Fixed

- **Web Server:** A certificate uploaded after `request.json` was removed in the container (the way back from settings that shut everyone out) is installed. It was left unread when the upload was as many changes after the removal as had been saved before it, for example the first upload on a kiosk that had saved only its update schedule: the certificate was not installed, its key stayed in the service's folder, and the page showed no problem until another change was saved.
- **Appearance:** A custom theme of dark ink on a middle gray keeps its text readable on the page behind its cards. The page was made darker, as for a dark theme, and the text on it had a contrast of 2.7 to 2.9 where 4.5 is required.

### Changed

- **Development:** Of the faults planted across the code, 245 went unnoticed by every test before this round and 79 do now; most of those change nothing a test could see, such as a comparison whose two sides are never equal. 46 tests were added and others sharpened, among them tests of every limit a settings page states, of reads that fail, of the root job's certificate steps, and of the check of an uploaded database.
- **Documents:** The decisions record that the check of an uploaded database does not test its rows against the schema's two CHECK constraints, and why.

## v0.28.4 (2026-12-24)

**A round for speed, each change kept only where a comparison showed its gain: a tablet's and a staff page's requests spend about half the time in the database, a directory sync and a purge run hold up check-ins for less long, and a start verifies a large record a third faster.** No page shows or does anything differently. The update adds no migration.

The figures are from the project's build machine on two cores, three alternating runs of the release before and of this one.

### Changed

- **Tablet:** The database's part of a check-in takes 0.12 milliseconds, down from 0.19, and of a check-out 0.08, down from 0.15. The lookup of the tablet that begins each of its requests takes half the time. With four tablets and three staff pages at work, a tablet's whole request took 0.83 milliseconds at the median, down from 1.53.
- **Staff pages:** Reading the session and the user, which begins every request, takes 0.028 milliseconds, down from 0.107.
- **Directory sync:** A sync of 2,000 people takes 31% to 52% less time (unchanged people: 0.12 seconds, down from 0.19), and one that removes everyone 77% less. No check-in is stored while a sync runs.
- **Retention:** A purge run of 500 visits, which check-ins also wait for, takes 11 milliseconds, down from 18. The midnight close of a site's open visits takes 17% less.
- **Start and Verify:** With a record of 100,000 visits, opening the database and verifying the record takes 0.75 seconds, down from 1.10, and allocates 87 MB of memory in passing, down from 459 MB.
- **Export:** The export of 100,000 visits takes 0.67 seconds, down from 0.72, and allocates 42 MB in passing, down from 115 MB.
- **Development:** A benchmark measures the start with the record verified. The driver that plants database faults in the tests also plants them in statements compiled beforehand, and tests hold that a statement is compiled once however often it runs.

## v0.28.3 (2026-12-24)

**A review of every page's layout and use: on the tablet a notice no longer covers the buttons and a full name finds its entry; on the staff pages nothing scrolls sideways in a laptop's window, and the list of pages shows where the reader is.** The update adds no migration.

### Fixed

- **Tablet:** A notice (a rejected field, a failed request, a new agreement text) stands above the screen. It lay over the buttons at the bottom of the window, where the on-screen keyboard also covers it.
- **Tablet:** I agree is enabled as soon as the last line of the agreement is in view, and until then a line beside the guest's name says to scroll to the end. The button used to stay dimmed until the guest scrolled past the last line, with nothing to say so.
- **Tablet:** In a list of more than twelve names, a guest who types the full name finds the entry. The search looked for the whole text in entries that read as a first name and an initial, and found nothing.
- **Tablet:** An email address the server would refuse (one without a dot after the @) is refused in the form. It used to be refused after the guest had read the agreement and tapped I agree.
- **Tablet:** A list of names stays as it is when an earlier, slower request for it fails late, and an answer that is no answer of the service (a network's sign-in page) shows the notice to try again. The first emptied the list; the second left the names unusable until the screen reset.
- **Staff pages:** In a window 768 pixels high, the list of pages opens with the current page's entry in view. On the last nine pages the entry was below the window.
- **Visits, Expected, Dashboard:** An email address or a purpose without a space breaks inside its card. It widened a visit's page to more than twice the window. A name, a company and a host wrap between their words, so the Registered Guests and Visits tables fit a window 1,366 pixels wide with their buttons in view.
- **Printing:** A staff page prints in the light palette in every mode. In dark mode a visit's record was printed in pale ink.
- **Screen readers:** An action that gives the same notice as the one before is announced again. A section the reader opened (Recovery instructions, Compile Options) stays open after an action on its page.
- **High contrast:** With the system's forced colors, the chosen theme, the chosen mode and the chosen way to replace a certificate show as chosen, and a drop-down list shows its arrow.
- **Users:** A Host with many sites no longer widens the table: the Sites button is cut with an ellipsis and the list opens as before. The buttons of a row that is being saved are dimmed.
- **Kiosks:** A registration that is rejected keeps the label and the site that were entered.
- **Buttons and fields:** A button that cannot be used no longer reacts to the pointer. A field left with a value its form refuses has a red border.

### Changed

- **Expected:** The table names who registered a guest under the host, and has no column for it.
- **Visits:** A Host without a site reads that no site is assigned, in place of a search that finds nothing.
- **Sites:** Remove is disabled for a site with a registered kiosk, which the server refuses to remove.
- **Users:** The button that resets two-factor authentication is red, like the other actions that cannot be undone.
- **Web Server:** The fingerprint is written as on the TLS Certificate page, in pairs separated by colons, and copied that way. A timeout reads 30 seconds or 2 minutes.
- **Updates:** The next scheduled update is written in the format of every other time on the staff pages.
- **Dashboard:** The three figures and the Site Summary have thousands separators.
- **Backups:** The restore form says the largest file it takes and offers only `.db` files.
- **Tablet:** The search box reads Type your first name. The names dim while a tap is answered.
- **Development:** The check now proves in a browser, on every staff page at 1,366 by 768 pixels, that nothing scrolls sideways or reaches out of its card and that the current page's entry is in view; on the tablet, that every button and field is at least 48 pixels high on each screen.

## v0.28.2 (2026-12-24)

**Fixes from a second review, cut across the whole code: a restore over an unreadable database no longer brings back a revoked tablet, and a fault in one notification no longer stops the service.** One behavior changes: removing the settings file to recover from a lockout starts the default update schedule the next night, not within the hour. The update adds no migration.

### Security

- **Restore:** A restore over a database that cannot be read revokes every tablet in the snapshot, as the design says: the tablets enroll again. It used to keep the snapshot's enrollments, so a tablet revoked after the snapshot was taken worked again.
- **Sessions:** A session dated more than a minute ahead of the clock is no session and is removed. One made while the host's clock ran ahead outlived the 30 minutes and the 8 hours by the difference once the clock was set right.
- **TLS Certificate:** A contact address that starts with a hyphen is refused; it is passed to the ACME client as an argument.

### Fixed

- **Notifications:** A fault while one channel delivers fails that delivery and is logged. It ended the service, and again at every start while the message that caused it was due.
- **Updates:** Removing `/var/lib/visitor/system/request.json` starts the default update schedule as on a first run: at its next hour, not in the minute after. A settings file that cannot be read starts no scheduled run at all.
- **TLS Certificate:** A test or a renewal is started only after the root job has saved that it starts it. While the state could not be saved, a requested test was ordered from the staging CA again every other minute.
- **TLS Certificate:** After the host's clock ran ahead and was set right, the root job takes the ACME client's results again and orders on time. It waited until the clock reached the times it had kept.
- **Authentication:** A directory sync that fails reports no account as linked or unlinked, on the page and in the log. It reported what it had done before it failed, which was undone.
- **Update run:** The line written when another run holds the lock fits 60 characters, as every line of the run must.
- **Database:** Two saves of the Database page at the same moment take turns.

### Changed

- **Documentation:** The design says how long a purged visit's details stay in snapshots when scheduled backups are off or failing: without limit, not seven days. The operator reference names every cause of `acme_failed` and says that the service raises `update_failed` while it cannot read the update run's result.
- **Development:** Six pieces of unused or duplicated code are gone, among them a time that was stored with a staged restore and read by nothing. Each line the update script words itself is checked for its length.

## v0.28.1 (2026-12-24)

**Fixes from a review of the whole code: only root can hold the update lock, a certificate client that can order nothing raises its alert, and a syslog collector that closes a connection early loses no line.** The update adds no migration.

### Security

- **Update run:** Only root can open the update lock's file, `/run/visitor-update.lock`. Any user in the container could open it for reading and hold the lock, which stopped the root job and every update.

### Fixed

- **Update run:** The daily start, which searches for nothing newer, leaves `update_failed` raised when an earlier run raised it. It used to end as passed and clear the alert.
- **TLS Certificate:** `acme_failed` is also raised when the client is turned on and nothing could be ordered for a day, because its setup is broken or no test of the saved choices has passed. Paused, it is not.
- **TLS Certificate:** A certificate for another key type is ordered as soon as its test has passed, as one for another hostname is. It used to wait for the next daily run.
- **TLS Certificate:** A certificate is not read while the client still writes it, and an expired one left by an earlier order raises no alert. A result file larger than 64 KB is not taken.
- **TLS Certificate:** An entry of `RESOLVERS` without a port is asked on port 53. The message for a TXT record that is already there says what to do when an interrupted order left it.
- **Auditing:** Log lines sent on a connection that the syslog collector closed within five seconds are sent again on the next one. They counted as delivered, and a collector that accepts a connection and drops it lost them. A collector may now receive such a line twice.
- **Auditing:** `sharepoint_failed` is no longer raised while every run still writes visits to the list before it stops at one the list refuses.
- **Email:** An SMTP server that refuses STARTTLS is reported as that. It was reported as a certificate that could not be verified.
- **Backup:** A copy to the server that runs into its time limit says so, and a restore whose upload was cut short is refused as incomplete with status 400, not 500.
- **Tablet:** After Undo, the Done screen waits for the answer and shows it for its full time. With a slow answer it returned to Welcome without one.
- **Appearance:** With custom colors, text keeps a contrast of at least 4.5 on the page, on fields and on every tinted background; a pale text color fell to 3.7 on some. The built-in themes are unchanged.
- **Staff pages:** While a form is being saved its own fields take no click, as its buttons do. On My account, a person who is in two directories keeps the navigation of the role they signed in with after a save, and a refused password change answers 429 after too many attempts and 503 while Active Directory is unavailable, not 400.
- **System:** A file of web server settings that cannot be read stops a save with its error. It was taken for a damaged file and replaced with the defaults plus the one change.
- **Media:** Every image and video has ten minutes to arrive. A small one on a slow connection was cut off at the server's write timeout.

### Changed

- **Speed:** A purge whose checkpoint is held up by a long read gives up after a quarter of a second and is tried again by the next run; check-ins waited up to five seconds behind it. A sync of the only directory looks nobody up in another one: an unchanged sync of 2,000 people takes 0.15 seconds, down from 0.7.
- **Documentation:** The operator reference says why a private repository is followed with a deploy key: a password in an HTTPS address is on git's command line during every fetch.
- **Development:** The check's search for dashes, private keys and access tokens fails when the search itself cannot run. The end-to-end run asserts the lock file's owner and mode, and that the daily start keeps a raised alert.

## v0.28.0 (2026-12-23)

**A kiosk builds with the newest release of every Go module by itself, and one point needs attention: the container must reach `proxy.golang.org` and `sum.golang.org` over HTTPS.** A kiosk that cannot reach them still installs this release, but no later one, and raises `update_failed` each night until it can. A site with a module proxy of its own names it in `/etc/visitor/goproxy` (see Added). The update adds no migration.

### Added

- **Update run:** Each update run asks Go's module proxy for the newest release of every module the service is built from and builds with them. A kiosk whose release is current but whose modules are not builds its running release again, so a fix in a module, the SQLite library included, reaches a kiosk on its next update run without a release of Belvedere. A module version that no release has named yet is taken only if Go's checksum database vouches for it, and never from a module's own repository.
- **Update run:** A release that does not start with the newest modules is built with its own, the versions it was released with; a running release with only newer modules to take stays as it is. `/var/lib/visitor-update/failed` marks such a build with the word `modules`: it is not tried again, and the release itself does not count as failed. The alert `update_failed` stays raised until the kiosk runs the newest modules.
- **Updates page:** The output of a run names each newer module that its build takes, and an update check reports a rebuild of the running release as available.
- **Setup:** The seed file `goproxy` holds the URL of a site's own module proxy. Provisioning installs it as `/etc/visitor/goproxy`, readable only by root; on an installed kiosk the file can be written by hand.

### Changed

- **Releases:** A release folder's name ends with a digest of its module versions, as `<tag>-<commit>-<go version>[+<level>]_<modules>`, and the folder keeps the `go.mod` and `go.sum` its binary was built from. A script of your own that reads the folder names needs the new form.
- **Update run:** A build of the running release again, for newer modules, another Go version or another processor, keeps the release before it for a rollback by hand; it used to remove it.
- **Update run:** The daily start, which rebuilds a release after a move to a host with an older processor, builds with the module versions the release had, which the kiosk keeps, and needs no module proxy.
- **Update run:** The system package upgrade no longer holds the update run's lock open for a service that a package's script restarts.
- **Development:** A module update is committed without a release, because a kiosk takes it by itself, and Dependabot is removed. `vendor/` stays in the repository for kiosks on v0.27.1 and earlier, which build from it. The end-to-end run has a module proxy of its own with made-up releases of one module: one good, one that stops the service, one that does not compile and one that Go's checksum database does not know.

## v0.27.1 (2026-12-22)

**Every module the service is built from is at its newest release, and each release is checked for that, for committed secrets and for the files a kiosk builds from.** The update adds no migration.

### Security

- **Modules:** The service is built from the newest release of each of its modules. `golang.org/x/crypto` moves from v0.54.0 to v0.62.0: four advisories were published for the older version (GO-2026-5932, GO-2026-6303, GO-2026-6354 and GO-2026-6355), none of them in code the service calls. The C runtime of the SQLite library, `modernc.org/libc`, follows its own newest release.
- **Releases:** A module with a newer release fails the check, and an update that changes a module the service is built from is released at once.

### Changed

- **Development:** The check compares `vendor/` with the modules it was made from, reads each vulnerability scan as a report and fails on one that is not whole, scans the build as well as the source, and searches the repository for private keys and access tokens. The end-to-end run builds a kiosk's release again in the lab and fails unless the two files are the same, and lists the advisories in the modules of a kiosk's Caddy. A run that passes keeps its records.

## v0.27.0 (2026-12-21)

**A stored password goes only to the server it was entered for, and fixes from a review of the whole code keep notifications, undone changes and scheduled backups from being lost.** The update adds no migration.

### Changed

- **Authentication, Notifications and Backups:** A new hostname for Active Directory, its secondary server or SMTP, or a new SMB server, requires the password to be entered again. A new hostname saved without it while Active Directory is off, or while SMTP is not the delivery method, deletes the stored password. A changed port, encryption or CA certificate keeps it.
- **Updates:** The root job saves that it starts an update run before it starts it. While its state cannot be saved, on a full disk for example, no update run starts and the page says why. It used to start the same run again every minute.
- **Authentication:** A sync that read a directory and could not save its accounts or host suggestions says so, instead of blaming the directory.

### Fixed

- **Notifications and visitor log:** When Microsoft rejects the app registration itself, email and Teams notifications wait and their alerts are raised. Each one used to be skipped as if its recipient had been rejected. The notice points to the Microsoft 365 page.
- **Microsoft 365:** A call that was waiting for its token while another Graph endpoint was saved no longer sends that token to the new endpoint.
- **Web Server:** An undo that cannot restore a file is tried again every minute until every file is restored, and Caddy is not restarted with files of both configurations. A change that was kept just before the root job was stopped is taken as the one in force.
- **Web Server:** Requiring FIPS mode is applied and verified also when it changes nothing else in the configuration.
- **Web Server:** The verification that a resumed session keeps to the TLS settings now resumes one.
- **TLS Certificate:** Turning Let's Encrypt off clears its earlier failures, which used to keep the alert raised. A setup that was cut short is completed by the next run, and an upload that could not be requested leaves no certificate behind for a later request.
- **TLS Certificate:** The DNS checks before a Let's Encrypt order no longer wait long for a DNS server that does not answer over TCP. A CAA record that names an ACME account no longer fails them: the CA decides.
- **Backups:** A last result dated in the future, after the clock was corrected, no longer stops scheduled backups.
- **Integrity:** Verify of a log that cannot be read to its end also reports that the recorded chain head was not found.
- **Expected Guests and Visits:** The date field accepts every date that one of the user's sites accepts, also while the sites are on different days. A search by date covers the whole day where the clock skips midnight.
- **Staff pages:** A page that polls after a form was submitted keeps updating. Settings and images saved by a browser that then disconnected are in use at once.

## v0.26.0 (2026-12-20)

**Staff pages write every time in the reader's time zone, the Web Server and TLS Certificate pages are laid out anew, and every notice reads in the design guide's forms.** The update adds no migration.

### Changed

- **Staff pages:** Every time is written in the time zone of the browser reading the page, without naming it; a browser without scripts gets the first site's. Dates stay the site's day, and messages to hosts still name their zone.
- **Web Server:** The page shows the Active Configuration beside the last verification, and its settings in seven cards in the order the web server applies them. TLS 1.2's cipher suites show only while TLS 1.2 is enabled. Key exchange groups have their IANA names and are labeled by curve, such as NIST P-256 (secp256r1), and the certificate's fingerprint can be copied.
- **Web Server:** The options a post-quantum mode refuses are disabled while it is selected, with the reason "Unsupported by the post-quantum configuration.": the classical groups and TLS 1.2 under Required, the hybrid groups under Off. They keep their ticks for a switch back. A refusal names the field and its choice as the page does.
- **TLS Certificate:** The active certificate sits beside how it is renewed (Let's Encrypt or by hand) and any pending CSR. Below, one way to replace it shows at a time, chosen by a row of buttons and starting with the one in use. The days remaining turn amber when the expiry alert warns, and a Let's Encrypt test lists each step as passed or failed.
- **Staff pages:** An action refused because of the state it found reads Failed to, the action, and the reason, such as "Failed to start the backup: a backup is already in progress." A rejection names the field as its label does. Directory syncs count Administrators, Hosts and suggestion group members, and buttons name their object, such as Verify visit log.
- **Kiosk:** After an Undo, the tablet tells the guest "You are still checked in" or "You remain checked out". A kiosk that is unavailable asks the guest to ask their host or the front desk for help.

### Fixed

- **Kiosk:** A guest whose expected guest entry lost the host's answer to the U.S. person question read "An answer to the US person question an answer is needed." It now reads "is required".
- **Staff pages:** A browser could fill the server's memory by sending another spelling of a time zone's path, such as `America//New_York`, in each request. Only a name spelled as the time zone database spells it is read.
- **Root job:** On a kiosk installed before v0.24.0, FIPS mode read "not read yet" until Caddy was upgraded. The web server's capabilities are read again.
- **TLS Certificate:** An import's notice and the page give a certificate's dates in the same time zone. A certificate that expired less than a day ago reads Expired, here and on the Microsoft 365 page, instead of 0 days remaining. While Let's Encrypt is set up but off, its card gives the date to renew by.
- **Updates:** Settings saved by a newer release say how to leave that state: install that release again from the console, or remove the request file, as the operator reference now describes.
- **Database:** The Compact notice gives sizes as the page does, in KB or in MB with one decimal.

## v0.25.0 (2026-12-20)

**The visitor log in SharePoint names a visit's state as the staff pages do, and fixes keep integrity alerts, visitor log items and notifications from being lost or sent twice.** The update adds no migration.

### Changed

- **Visitor log:** The State column holds the words the staff pages use: On site, Checked out, Closed by staff or Closed by system. It held open, checked out, closed by staff and closed by the system. An item written before this release takes the new words when its visit next changes. A SharePoint view or flow that filters on the old words must be changed.
- **Microsoft 365:** When Microsoft limits requests or answers with an error of its own, the staff pages say so, with the status code, instead of "Microsoft did not respond".
- **Updates:** "Next scheduled update" follows the root job's own rule: a schedule turned on after its hour shows a start within the minute, and a day whose run has started shows the next day. "Last update started" no longer counts a Check for updates.
- **Expected Guests:** After Find host, a note under the form says how many people the Host list holds, or that nobody at the selected site matches.

### Fixed

- **Integrity:** A recorded chain head that Verify did not find raises `chain_missing_head` again after a restart, at every Verify until a head that is found is entered. A restart used to clear the alert.
- **Visitor log:** A visit whose details were purged before the visitor log wrote it still gets an item, without the details. It used to get none.
- **Notifications:** A message the mail server took and did not confirm is not sent again, so a slow server no longer gets copies. The log has a warning, and the Notifications page's test email says to check whether it arrives.
- **Notifications:** Saving an expected guest no longer ends a wait that a mail server or Microsoft asked for. Only a save of the Notifications page does.
- **Tablet:** An Undo whose answer was lost says that the undo could not be confirmed and that the Check out list shows the guest if still checked in. It used to say the guest remains checked out.
- **Web server:** A restart of Caddy is proven within the minute, instead of at the next hourly proof.
- **Updates:** Caddy is restarted whenever the program it runs was replaced, also after an update run that stopped once the upgrade had replaced it.
- **Provisioning:** A run that stopped before restarting the service or Caddy for changed files has the next run make the restart.
- **Root job:** A data directory copied from another container is not taken for a new request: Update now, Check for updates and a Let's Encrypt test or renewal it held are not repeated.
- **Service:** A write of a file that fails leaves no partial copy beside it.
- **Settings and Auditing:** The help for the retention period gives the deletion rate, 500 visits per minute, and Auditing calls the daily log line the chain head, as the Integrity page does.
- **Web Server:** The lockout note and the operator reference say that removing the request file also turns off certificates from Let's Encrypt.

## v0.24.2 (2026-12-19)

**A certificate from Let's Encrypt is checked again for trust every time the web server is proven.** The update adds no migration.

### Fixed

- **Web server:** The root job's proof of the web server, after every change and at least every hour, now also checks that a certificate from Let's Encrypt still chains to a trusted root for its hostname. It was checked only when it was installed. A failure raises `tls_failed`. A certificate imported on the TLS Certificate page is checked as before: the web server must serve exactly that certificate and chain.

## v0.24.1 (2026-12-19)

**Nothing a guest or a member of staff sees changes.** The update adds no migration.

### Changed

- **Documentation:** The design guide, the decisions, the setup and operator pages and the Microsoft 365 guide are shorter, and each fact is stated in one place. No command, setting or step changes.
- **Code:** Comments in the code and the scripts state only their reasons. No code changes.

## v0.24.0 (2026-12-19)

**The Web Server page gains post-quantum and FIPS 140-3 modes, every change to the web server is proven before it is kept, and the TLS Certificate page gets certificates from Let's Encrypt.** The update adds one migration, which links each of a site's people to their account, and saves a safety copy of the database first; v0.23.0 still opens the database after it. A request saved by this release records a newer format, so a rollback to v0.23.0 leaves the web server's settings and the update schedule as they are until this release is back.

### Added

- **Web Server:** Post-quantum key exchange: Off, Prefer (a client with a hybrid group uses it, others a classical one) or Require (TLS 1.3 with a hybrid group only). FIPS 140-3 mode, offered only where the installed Caddy was built with a validated Go Cryptographic Module; the stock Alpine package is not, and the page says what is missing. Port 80 can be turned off. The header and idle timeouts can be set. Preview shows the policy the choices put in force without saving them.
- **Web Server:** The page shows the policy in force: TLS versions, groups, suites, protocols and ports, the served certificate's key, the Caddy version, and when the root job last proved it. Groups and suites the installed Caddy does not accept are shown and disabled.
- **Web Server:** A change that refuses connections the previous settings accepted, or a certificate that is self-signed or from another authority, must be confirmed on the page within three minutes. Without the confirmation the root job restores the previous settings by itself.
- **Alerts:** `tls_failed`, raised when the web server does not serve the certificate and settings in force.
- **TLS Certificate:** Certificates from Let's Encrypt, for a kiosk whose hostname is in a public DNS domain. The Administrator chooses how the CA validates the name: DNS-01 through any DNS provider the ACME client (lego) supports, all of them listed on the page; HTTP-01, through Caddy at port 80; or DNS-PERSIST-01, a preview, with one TXT record that the page shows and that is published once. A provider's credentials, and an external account binding for a CA that demands one, are files root writes, so no secret passes through a page. Only lego's RFC 2136 provider is tested in the lab; DNS-PERSIST-01 is a draft that Let's Encrypt offers in staging only. TLS-ALPN-01 is not offered. Save and test checks what the method needs and the CA, then orders a test certificate from the CA's staging environment, which is never installed. Turn on orders the real certificate, which is installed through the same checks and confirmation as an imported one, and renewed by the kiosk. The page shows the source, the next attempt, the last success and failure, and has Renew when due, Pause and Turn off. Nothing changes until an Administrator turns it on, and the private CA, the CSR and the import are unchanged. The operator's guide has the DNS setup under "Certificates from Let's Encrypt".
- **Alerts:** `acme_failed`, raised when orders from Let's Encrypt have failed for a day or a certificate from it could not be installed.

### Changed

- **Web server:** A change is validated by Caddy in a staging folder before anything in force changes, the files in force are kept until the change is proven, and a change interrupted halfway is undone by the next run. The root job checks with its own client that the served certificate, chain, groups, TLS versions and suites, port 80 and HTTP/3 are exactly as asked, after each change and every hour.
- **Alerts:** `certificate_expiring` is raised by the root job, within a minute, once the certificate is within a fifth of its lifetime of its expiry and never more than 30 days before it. It no longer waits for an update run.
- **Web Server:** Choices that failed or were not confirmed are not tried again when another page is saved. Saving the same choices again retries them.
- **Expected Guests:** The Host list shows at most 20 people of the selected site that match the Host field, and Find host searches without script. With 50 sites per Host and 100,000 people the page takes 9.7 ms where it took 541. A host written as a listed person who is not at the selected site is refused.
- **Directory sync:** Each of a site's people is linked to their account, so a person whose Active Directory and Entra ID accounts are linked is listed once among the site's people, in the tablet's suggestions and on the Expected Guests form, and a Host who is also in the site's group is not listed twice. A sync of a site of 1,000 people takes 3.8 ms where it took 1.1.
- **Notifications and the visitor log:** They wait as long as Microsoft's Retry-After asks, at most 15 minutes, and 5 minutes after a mail server's temporary reply or a throttling answer without a time, instead of trying again every minute. A wait holds back only the delivery that was asked to wait, and saving its settings ends the wait.
- **Notifications and the visitor log:** Each email, Teams notification and visitor log write has 20 seconds in all, and a token request 15 seconds, so a server that accepts a connection and never answers no longer holds up delivery. An SMTP message has 20 seconds instead of 30.

### Fixed

- **Directory sync:** A sync requested while another is in progress is refused with "Failed to synchronize the directories: a synchronization is already in progress." It used to run a second time beside the first. A save of the Authentication page is still stored, and the daily sync counts a sync in progress as its own.
- **Service:** Two restarts in quick succession can no longer leave two service processes running. A start ends only once its supervisor can be stopped, and a second service on the same data directory waits until the first one ends.
- **Provisioning:** A restart for changed settings waits for an update run in progress instead of overlapping its restart.
- **Notifications:** An SMTP server that refuses the connection in its greeting (for example 421, too many connections) is reported as such, with its reply, instead of as an unexpected response for the encryption setting.

## v0.23.0 (2026-12-19)

**This release is dedicated to speed and to steady use of memory, measured on a container with two cores and 1 GB.** Nothing a guest or a member of staff sees changes, except that the Users page and the export are faster. The update adds no migration.

### Fixed

- **Notifications:** A message that the mail server or Teams accepted just before the service stopped is no longer sent a second time after the restart.
- **Database:** A full ANALYZE run by hand on the database, or on a snapshot that was then restored, left sampled values of the indexes in the planner's statistics: staff sign-in names, addresses and kiosk token hashes, also of accounts that were removed later. The service now removes them at every start, and a start that cannot remove them fails. The service itself never gathered them.

### Changed

- **Export:** The CSV file is built in memory from one read of the record and then sent with its length, so a download that is cut off cannot pass for a complete file, and a slow download no longer holds up the purge. At 100,000 visits the export needs about a third of the memory it needed (31.5 MB at its peak, against 104), a quarter less processor time, and ends 10% sooner. The log line of an export adds the rows the connection accepted (`written`) and, for an export that stopped early, why (`stopped`).
- **Users:** With 100 Hosts at 50 sites the page takes 13.5 ms where it took 18, and is 577 KB where it was 653.
- **Retention:** The per-minute purge reads only the visits from the oldest one that still has its details: 0.3 ms where it took 6.3 at 5,000 visits. The midnight close and a purge of many visits take 20 to 30% less time.
- **Directory sync:** A site's people are written only where they changed: a sync that changes nothing writes nothing for them.
- **Staff pages:** One exceptionally large page no longer leaves its memory held for good, and a reused page buffer is cleared first.
- **Update run:** The build runs at the lowest priority, so the lobby is answered as quickly during an update: a light request's slowest one in a hundred took 4.2 ms where it took 5.9, and the build takes as long as before.

## v0.22.0 (2026-12-18)

**This release is dedicated to the quality, speed and efficiency of the code and the staff pages.** The staff pages look different: every field has a border, nothing is dimmed, a section that is switched off is marked Off, and several headings and explanations are shorter (see Changed). The Users page lists at most 100 accounts, and a search finds the others. The update adds one index to the database.

### Security

- **Sign-in:** A failed Entra ID sign-in no longer writes Microsoft's response text into the log. The log keeps the status and the error code.
- **Directory sync:** A connection to Active Directory reads at most 16 MiB from the server. A sync that needs more fails and raises `directory_failed`.
- **Releases:** A release no longer carries the SSH host keys of the repository's host. A kiosk that follows a private repository gets the host's keys once, at setup; the deployment guide says what to do when the host replaces a key.

### Fixed

- **TLS Certificate:** A certificate that was uploaded while an earlier request to the root job was still unanswered is reported on the page when it is refused. It was taken with the earlier request, and the page showed no error for a certificate that was not installed.
- **Updates:** Update now or Check for updates, pressed first after the request file was damaged or deleted, starts its run.
- **Tablet:** An enrollment that cannot store the browser's key fails as a whole and leaves the code valid. The tablet was enrolled without its key.
- **Users:** A new local account with an email address is created whole or not at all. A failure after the account was written left it without its address, and a second try found the name taken.
- **Sites:** The limit of 50 sites holds for two saves that arrive together.
- **Settings:** A stored organization name that the Settings page refuses no longer keeps the stored address and retention period from loading.
- **Appearance:** An uploaded logo or background is written to disk before it replaces the old one, so a power failure cannot leave an empty file.
- **Provisioning:** An interrupted provisioning run leaves no temporary file.
- **Microsoft 365:** The page says why a stored registration did not load at startup, as the Authentication, Notifications and Auditing pages do for their settings.
- **Update run:** A release that a power failure or a killed run left switched in but not yet checked is checked by the next update run, at the latest by the daily start, and rolled back if it does not start. It stayed in place unchecked until the next release. The output of a killed run is kept in the log.
- **Staff pages:** The error page keeps the staff layout and no longer asks the database for the user again after the database failed.

### Changed

- **Users:** The page lists at most 100 accounts, with a note when there are more, and a search finds the others; it searches in the database. With 2,002 Hosts at 50 sites, the page took 324 ms and now takes 18, as does the response to each change of a row. A search takes 22 ms where it took 49.
- **Users:** A directory sync states the role of everyone it lists, also of a person who has signed in before. An open session keeps the role of its own sign-in. Unlink and Relink are removed: nobody needs to separate two linked accounts by hand. Two accounts that a name linked are still separated by the service when their security identifiers differ.
- **Staff pages:** Every field has a border in the edge color. A placeholder is drawn in the muted color, and nothing is dimmed. A section that is switched off keeps its text and carries the tag Off. The color of a button under the pointer is computed for contrast: a custom orange reached 3.1 to 1 with its text and now reaches 6.7. The text follows the browser's font size. A link at the top skips the navigation for a keyboard. The account and Sign out stay in view. A hint is announced with its field.
- **Sites:** The list is titled Configured Sites. Name, time zone and front desk email are each a column, and the local time is shown under the time zone. An empty front desk email reads None.
- **Expected Guests:** The list is titled Registered Guests.
- **Database:** The first card is titled Properties. The explanations of the four tasks are shorter and come before the buttons, and Compact has its own icon.
- **Authentication:** The explanations of two-factor authentication are shorter, and the notes about groups are in a card of their own, Directory Groups.
- **Web Server:** The three cards about TLS are one card.
- **Settings and Backups:** Two explanations are shorter.
- **Auditing:** A rejected certificate of the syslog server, and a syslog server that does not respond, are worded on the page.
- **Root job:** A refusal on the Web Server and TLS Certificate pages reads as one sentence. `visitor system` and `visitor version` followed by a further word print the usage text and do nothing.
- **Speed:** The Dashboard and the Visits page of a Host whose sites have few visits no longer read the whole record: at 5,000 visits, 16 ms becomes under 1 ms. A Host of all 50 sites pays 5 ms for the Dashboard and 9.5 ms for the Visits page. With 2,000 Hosts assigned to 50 sites, the Expected Guests page takes 17 ms where it took 44, and a tablet's list of names takes 2.6 ms where it took 9.4 when every Host is assigned to every site. Registering an expected guest is faster with many sites. Sixteen sign-ins that wait together make one request to Microsoft for a token and one for its configuration.
- **Dashboard:** An Administrator's short Dashboard can list an ended visit of a site that was removed, as the Visits page already does.
- **Shutdown:** Stopping the service waits at most three seconds for the syslog server. It could wait 13.
- **Development:** The lab's builder has 16 cores, and the check takes about 40 seconds. The end-to-end run judges a notice by where the page shows it and whether it reports a success or a failure; its words are held by the handler tests and the browser tests. The end-to-end run kills an update run after its switch and checks that the daily start finishes it. An end-to-end run that was killed no longer leaves containers behind; the next run destroys them. The fault planter plants faults in `http.Error` and the database pragmas, and the test database's faults wait for a statement of their own kind. A test holds every released migration to the schema it was released with. A browser test holds every staff page to its window. The kiosk page's browser test is four scenes side by side, 2.9 seconds where it took 9.7.

## v0.21.0 (2026-12-17)

**Every notice on the staff pages and the tablet has new wording, and two points may need attention.** A log collector rule that matches the text of a notice, in the field `refused`, needs the new text (see Changed). And Verify is stricter: a record that someone rewrote in another form, which passed before, now raises `chain_broken`. A record that the service wrote passes as before. The update changes no table.

### Security

- **Record:** Verify, and a restore, report a row that is not stored in the form the service writes: a time in another notation, an empty text or a zero where the service writes no value, or a salt in capital letters. Such a row has the same hash, so it passed, and a rewritten time moved its visit to another day in the check-out list, the midnight close, the purge and a search by date.
- **Update run:** Every update run sets `/etc/visitor/repository` to mode 0600. A kiosk that was set up before v0.14.0 kept the file readable by everyone until `chmod 600` was run by hand, and the address can contain a password.
- **Safety copies:** A copy of the database that could not be finished before a migration is deleted, at once and by the daily clean-up. It stayed in the data directory under another name, with guests' details in it, and was never removed.
- **Users:** A search on the Users page no longer matches the internal identifier of a directory account.

### Fixed

- **TLS Certificate:** A certificate that the root job refuses, or with which the web server does not start, is always reported on the page. If the root job ran between the two files the service writes, the page stopped waiting and showed no error, although the certificate was not installed.
- **Tablet:** A clock that was set back no longer keeps a tablet on the enrollment page or delays its hourly reload.
- **Sites:** Saving the row of a site that was removed meanwhile is answered with "not found". It added the site again.
- **Users:** Unlink no longer fails when a user without accounts is left over from an earlier unlink.
- **Authentication, Notifications, Auditing:** A CA certificate that has expired no longer refuses a save while the saved settings do not connect with it, as when its transport is turned off. An expired CA certificate of the directory is reported before a connection is tried.
- **Notifications:** The reason why stored settings did not load is removed when the page is saved. It stayed until the next restart.
- **Alerts:** The Teams alert counts two per-minute runs that fail one after the other. A run that a check-in or a saved page started counted as well, so two check-ins in a second could raise the alert for one timeout.
- **Alerts:** An alert for email, Teams, the syslog server or the SharePoint visitor log stays raised across a restart also when the database write that stored it failed once: the write is tried again every minute.
- **Email:** A subject or a name that holds both a control character and a byte that is not valid UTF-8 is sent as valid text.
- **Directory sync:** A connection to Active Directory that is being made or signed in ends when the sync is canceled, by a restart or by leaving the page. It ran until its timeout.
- **Update run:** The daily start, which rebuilds a release after a move to another host, no longer needs the repository: it goes on when the fetch fails, builds from its copy, and ends as failed so that the alert stays raised. A kiosk whose new host could not reach the repository yet stayed down for another day.
- **Update run:** A lock file that a power failure left in the copy of the repository no longer stops every later update run. On a full disk the run still writes its last line and its log, and never replaces the status with half an outcome.

### Changed

- **Notices:** A notice that reports a result has one of two forms. A success reads "Successfully saved the settings." and a failure reads "Failed to synchronize from Entra ID: the app registration is missing a permission.", with the reason after the colon. A notice with several results shows each on a line of its own: "Successfully synchronized 3 administrators and 2 hosts from Entra ID." A message that rejects what was entered keeps its form (is required, must be). The root job's responses and the tablet's messages follow the same wording.
- **Notices:** A checkpoint that a reader held up, and a Relink that found no matching account, are shown as problems, with status 409 and 400. They were shown as successes.
- **Log:** Every staff form that is refused has the field `refused` with the notice the page shows, also one that is refused as not found, already under way or too large. The text of every notice changed with the wording above. A long request that cannot extend its deadline logs `deadline_error`.
- **Retention:** One purge run takes at most 500 visits, and the following minutes take the rest. A purge of very many visits at once, as when a retention period is first set, held check-ins back until it ended.
- **Visits:** A search by text with no start date reads no check-in from before the oldest visit that still has its details. It read every check-in of the record for a name that few visits match.
- **Staff pages:** With 50 sites, the Dashboard takes 2.0 ms where it took 4.5, and Expected Guests 4.6 ms where it took 7.4: one query reads all sites. The Updates, Web Server and TLS Certificate pages read the root job's two files once per request, and a stylesheet's rules for the look are made once per change of the look.
- **Midnight close:** A site's next midnight reads one day of check-ins, not all of the site's check-ins.
- **Development:** The decisions state each decision once, under its subject, and the design guide has a map of what to read for a change. Comments that repeated the code or told its history are removed, and 21 wrong ones are corrected. A limit is never raised, removed or met by packing code. A lab command starts its work after 2 seconds where it took 6: the builder keeps `vendor/`, and the host's certificate is read in a tenth of a second. A lab command that cannot read a container stops and creates nothing. The end-to-end run plants a fetch that fails from an address with a password, a lock file in the copy of the repository and an address file that everyone can read.

## v0.20.0 (2026-12-17)

**The first directory sync after this update links accounts by email address. Look at the Users page afterwards.** The sync runs when the new release starts. Two accounts of one person that Active Directory and Entra ID list separately, such as an administrative account that exists in each, become one user. The user that has signed in is kept, or the older one, with the sites of both, and it is disabled if either was. The sessions of the user that is removed end once. A link that is wrong can be undone with Unlink on the same page. The update adds three columns to the database at its first start and changes nothing that exists, so v0.19.0 still runs on the database afterwards. That version ignores the Unlinked tag, and links such an account again if both accounts have the same user principal name.

### Security

- **Sessions:** A session of a directory user keeps the role that its own sign-in was given, until it ends. A person who is a Host in one directory and an Administrator in the other has, in each session, the role of the directory that session signed in through. A sign-in through one directory used to change the role of the sessions that were open through the other. A session that is open during the update follows the user's role as before until it ends, at most eight hours later.
- **Users:** An account that a directory stopped listing before its first sign-in, and lists again later, is matched like any new account. It returned to the user it had been linked to before, without a check, also when the name that linked the two had changed in the meantime.
- **Directory sync:** A user principal name or an email address that a directory no longer has for an account is removed at the next sync, and no longer links that account to one in the other directory. It was kept until the directory gave another value. A person whose accounts have no address left has none, and gets no email.

### Added

- **Users:** A person's two accounts are linked by email address where no security identifier and no common user principal name links them. The address of one account must be the address or the user principal name of the other: an administrative account in Active Directory whose `mail` attribute is the name of the same person's account in Entra ID is the case it is built for. The address links only if it is one account's on each side. An address that a second account of either directory also has, as its address or as its user principal name, links nobody, so an administrative account that names the mailbox of an everyday account is not taken for it. An address never links two accounts whose security identifiers differ. Among the names that a site suggests on the tablet, only a common user principal name makes two entries one.
- **Users:** Unlink, on a person in both directories, lists the Entra ID account as a separate user again, after a confirmation. The Active Directory account keeps the sites and two-factor authentication. The Entra ID account starts with no sites, its sessions end, and it has the tag Unlinked: no name links it again until Relink is selected on it, which links it at once if an account still matches. Accounts that a security identifier links are one account in Active Directory and are not offered Unlink.
- **Users:** Two accounts that a name linked are unlinked by the service itself as soon as each has a security identifier and the two differ, which shows them to be two accounts in Active Directory. That is usually the first sign-in through Entra ID. A sync that is started on a page says how many: "Accounts unlinked by security identifier: 1."

### Changed

- **Microsoft 365:** The step for the redirect URI describes both layouts of the Authentication page in the Microsoft Entra admin center: Add Redirect URI in one, Add a platform under Platform configurations in the other. It names the error that Microsoft shows when the step was missed, AADSTS500113, which the connection test cannot detect.
- **Directory sync:** With two directories of 2,000 people each, the sync of one directory holds check-ins back for 0.3 seconds where both list the same people, and for 0.6 to 0.8 seconds where no person is in both.
- **Log:** A sign-in that unlinks two accounts has the field `unlinked_user`, and a sync from a page `unlinked_users`. The daily sync and the sync at startup write one line, `directory sync`, with `joined_users` and `unlinked_users`, when they linked or unlinked an account. The changes `unlink` and `relink` of a user are logged like every other change, and a relink says in `linked` whether an account matched. A restore that is refused logs the notice that the page shows, `Database not restored.` followed by the reason: a collector rule that matches the reason alone at the start of `refused` needs the new text.
- **Development:** The lab's commands take turns, and the builder frees space before it builds. The release script does not repeat the check and the end-to-end run that passed on the same commit within a day. Fault planting builds the tests once for all faults, which brings a full run from 45 minutes to 5, and can be limited to the lines changed since a commit. The end-to-end run links, unlinks and relinks an administrative account that exists separately in each directory.

## v0.19.0 (2026-12-17)

**The web server restarts once after this update, and four points may need attention.** The update changes the web server's configuration, so Caddy restarts within a minute of the new release starting; tablets and staff pages reconnect by themselves. A TLS certificate with an Ed25519 key or an ECDSA key on P-521 is rejected when it is imported: no Chromium browser connects with either, so use RSA of 2,048 bits or more, or ECDSA on P-256 or P-384. A front desk address, a From address or an alerts address with a character outside ASCII is rejected when it is saved; enter an internationalized domain in its `xn--` form. A kiosk that was set up before v0.14.0 needs `chmod 600 /etc/visitor/repository` run once as root. And the web server's log may hold the address of a search from before this update (see Security): to remove such lines, run `truncate -s 0 /var/log/caddy/caddy.log` and `rm -f /var/log/caddy/caddy-*.log*` as root.

### Security

- **Web server:** Caddy no longer writes a request that failed to its log. While the service was stopped, a search on the Visits page that Caddy answered with 502 left its address, with the name that was typed, in `/var/log/caddy/caddy.log`. That log now holds only what Caddy reports about itself.
- **Kiosk:** I agree stays disabled when a new agreement text arrives while a check-in is being sent. A guest could agree to a text that had not been shown to its end.
- **Sign-in:** A sign-in through Entra ID counts against the limit of 20 sign-in attempts per source address in 10 minutes, and a callback without a started sign-in is refused before Microsoft is asked.
- **Rate limits:** Each limit counts at most 1,024 kiosks, source addresses or accounts at one time, so a flood of addresses cannot take memory without limit. While a limit is full, an attempt from a new address is refused as one over the limit is. The limit on sign-in attempts per name has room for every name the addresses can try, so a flood of names does not keep an account from signing in.
- **Email:** An SMTP session reads at most 64 KB from the mail server, so a faulty server cannot fill the memory. The server's reply shown after a failed test message is cut at 300 characters.
- **Staff forms:** A form sent as a file upload to a page that takes no file is refused with status 415. Such a form could be saved with every field empty.
- **Update run:** Only root can read the copy of the repository that the update run fetches.
- **Backups:** The stored SMB password is deleted when the Backups page is saved with another destination or without an SMB username. The public key and the host key record of the SSH destination have mode 0600.

### Fixed

- **Directory sync:** A group that no longer exists in Active Directory or Entra ID is skipped, and every other group is read. Active Directory answered for a deleted, renamed or moved group as for an empty one, so the nightly sync removed the accounts of its members who had not signed in yet, with their sites, and emptied a site's list of suggested names, without an alert. A missing Entra ID group stopped the reading of every later group. The alert is raised, and the notice names the group or the site.
- **Directory sync:** A sync that is canceled, by a restart or by leaving the page, no longer raises the directory alert. A group that could not be read is asked for once in a sync, not once for every site that uses it. With two directories that list the same 2,000 people, a sync holds check-ins back for half a second at most, where it was up to two seconds.
- **Alerts:** The alerts for email, Teams, the syslog server and the SharePoint visitor log stay raised across a restart. A restart cleared them, and the alerts address was told of a recovery that had not happened.
- **Alerts:** One timeout or throttling answer from Microsoft no longer raises the Teams or SharePoint alert. The alert is raised at once when Microsoft rejects the request, and otherwise when the next attempt, a minute later, fails too.
- **Alerts:** A syslog server or load balancer that accepts a connection and closes it at once no longer clears and raises the alert every minute. The outage ends when a connection has lasted five seconds.
- **Alerts:** Notification or auditing settings that could not be loaded at startup raise the alert of what they had turned on, and the page states the reason, until the page is saved. They were turned off with one line in the log.
- **Log:** An email that cannot be sent is logged once when its alert is raised, not every minute while the mail server is down.
- **Microsoft 365:** A From address with a slash, a question mark, a number sign or a percent sign is sent from. Every message from such a mailbox was skipped, and no alert was raised.
- **Kiosks:** A tablet whose site is not configured, as after a restore of an earlier snapshot, keeps its key and works again when the site is added. It was told to enroll again. A registration that fails leaves no kiosk behind.
- **Restore and reset:** A restore that a second start completes leaves every kept tablet its key, and every restore and reset is recorded in the log, also one whose first start was interrupted.
- **Settings:** An address or a retention period that is set and cleared before the next restart is not read from the settings file again, and neither are sites that were all removed.
- **Staff pages:** An answer that is not a page of the service, such as the web server's own error while the service restarts, reloads the page. It left an empty page.
- **Staff pages:** An internal error keeps the navigation of the signed-in user. It showed the layout of the sign-in page.
- **Staff pages:** A browser no longer offers to fill the certificate import password, the SMTP password and the bind password with a saved sign-in password.
- **Update run:** The daily start only rebuilds a release that cannot start on this host's processor. It also upgraded packages and installed a newer release, also where automatic updates were off. A fetched copy of the repository that is damaged is made again.
- **Update run:** A run that waited five minutes for another run and did nothing ends with exit status 75, and provisioning says so. It ended with 0.
- **Provisioning:** A run that was cut short while it installed a file can be run again, and a second run from a clone of another repository says that the kiosk does not follow that clone.
- **Certificates:** The dates in a certificate notice are in the time zone of the first site, as on the page under it. They were in UTC.

### Changed

- **Log:** A request whose handler fails unexpectedly is answered with status 500 and logged as an error with its route and request ID. Every rejected form records its reason in a `refused` field. A refused directory sign-in names the account. Three fallbacks at startup are logged: database tuning, a site's time zone, and a logo or background that could not be loaded.
- **Authentication, Notifications, Auditing:** A CA certificate that has expired is named on the page, where the list of certificates was. The Authentication page says when its saved settings were rejected at startup.
- **Agreements:** A text with a character that cannot be seen, such as a zero-width space pasted from a word processor, is not published. The notice names the line.
- **Staff pages:** Ten more pages open with one line that says what they configure. A label is the name of its setting alone, with (optional) where the field may be empty, and limits are in a note under the field. Numbers have a comma between the thousands, sizes are in KB or MB, and a count of one reads 1 day and 1 event.
- **Staff pages:** On site is a tag on every page that shows a visit. Buttons side by side have the same gap on every page, and every button of a card has an icon. The Integrity check button on the Database page is Check integrity.
- **Backups:** The two buttons of Manual Backup are explained in a table. A saved SMB password is stated in a note under the field.
- **Appearance:** Links, tags and the current navigation entry meet the contrast for text with every accent color, so a link is slightly darker with several of the ready-made themes. The mode and theme buttons state to a screen reader which one is selected.
- **Web Server:** The root job asks Caddy for its version only after the program was replaced, not every minute.
- **Email:** The log line for a recipient whose address cannot be mailed says so, without a reply code.
- **Documentation:** The README states the project's status, its requirements and its limits. The operator reference gains the format of the settings file, every file location, the first steps for a kiosk that does not answer, a database that cannot be opened, a snapshot over 64 MB, and the complete list of what a rebuild configures again. The integrations are tested against stand-ins only, and the documents say so.
- **Development:** A test can make one statement of its database fail, and tests set the clock of the syslog sender and the visitor log, so tests now reach the handling of a failed database statement and of waits that fault planting had shown to be untested. The end-to-end run updates a kiosk from the previous release and checks that a failed search leaves nothing in the web server's log.

## v0.18.0 (2026-12-16)

**Log messages are reworded.** A rule on a syslog collector that matches a message by its text needs the new text. The keys of a log line and the structure of the log are unchanged. Nothing else in this release requires action.

### Changed

- **Log:** The messages the service writes to its log, the names of its scheduled jobs and its error texts are in plain English. For example, "telling people failed" is now "sending notifications failed", "a value of the settings file was not taken" is now "a value in the settings file was rejected", "the record failed its check at startup" is now "the visit log failed verification at startup", and "the collector of the log takes lines again" is now "the syslog collector is accepting lines again". The scheduler's job names say "check whether" and "sync the directories" where they said "say whether" and "read the people of the directories".
- **Users:** An Administrator cannot change their own role. The Role box in their own row is locked, and the server rejects the request. A role is saved as soon as it is selected, so one selection in the wrong row ended the Administrator's own access at once. Another Administrator can still change the role.
- **Staff pages:** A section that explains two or more named items lists them in a table, with the name on the left and the explanation on the right, as Fixed Configuration on the Database page does. This applies to Maintenance and Performance Tuning on the Database page, to Two-Factor Authentication on the Authentication page, and to sections of the Sites, Users, Expected Guests, Settings, Microsoft 365 and Web Server pages. A single hint under a field is still a paragraph.
- **Database:** The introductory line under Maintenance and the one under Performance Tuning are removed.
- **Documentation:** The design, the decisions, the README files, the Microsoft 365 guide and the comments in the code are rewritten in conventional technical English. Statements that did not match the code are corrected; the service behaves as before. The job that cron starts as root every minute is called the root job everywhere. Three headings are renamed: "Who is told" in the design is now "Notifications", and in the decisions "Settings and the look" is now "Settings and appearance" and "The container and root's run" is now "The container and the root job".
- **Development:** The tests run in parallel and in a random order, and the quality gate fails when they execute less than 85% of the service's statements. The gate takes about half a minute, where it took a minute. Test names, failure messages and the lab scripts' own messages are in plain English. A new lab command, `sh scripts/lab/mutate`, measures the tests by planting small faults in the code. After its first run, 73 tests were added and many strengthened, and the tests now notice 96% of the planted faults, where they noticed 83%.

## v0.17.0 (2026-12-16)

**Sign in with Microsoft is disabled after this update until it is configured again.** Entra ID authentication now uses an app registration that authenticates with a certificate, and roles are assigned by membership of two groups. The issuer, client ID, client secret and the two app role values on the Authentication page are no longer used, and the stored client secret is deleted. Local accounts and Active Directory accounts can sign in throughout. To enable Sign in with Microsoft again, configure the app registration on the new Microsoft 365 page, then enter the two group object IDs on the Authentication page. `docs/MICROSOFT365.md` describes the steps in the tenant.

### Added

- **Microsoft 365:** New page for the single app registration that Belvedere uses to connect to Microsoft 365: the cloud (Commercial and GCC, GCC High, or Other with custom endpoints), the directory (tenant) ID and the application (client) ID.
- **Microsoft 365:** The app registration uses no client secret. Generate certificate generates a private key, which never leaves the server, and a certificate valid for two years to download and upload to the app registration. Generate new certificate creates a pending certificate beside the active one, which becomes active at the first authentication Microsoft accepts it for, so a renewal has no gap. An alert banner is shown 30 days before the certificate expires.
- **Microsoft 365:** The Permissions section lists the Microsoft Graph application permissions Belvedere uses, `GroupMember.Read.All` and `User.ReadBasic.All` for Entra ID, and shows whether each is granted to the app registration. A granted permission that Belvedere does not use has the status Remove. Test connection queries Microsoft immediately.
- **Microsoft 365:** Download Teams app provides a Teams app package for the app registration, to upload in the Teams admin center. The app only posts notifications to the activity feed of the users it is installed for: it reads no data, has no tab and no bot, and requires no Entra ID permission. If the app registration holds the Microsoft Graph permission `TeamsActivity.Send`, which allows notifying any user in the tenant, the page shows a warning.
- **Microsoft 365:** The Other cloud has a third endpoint, the Teams endpoint.
- **Microsoft 365:** The page lists the steps that configure the app registration beside its form, under Microsoft Entra Setup: one line per step, in the navigation and labels of the Microsoft Entra admin center, with the redirect URI to copy and a link to the admin center of the selected cloud. The Teams App section lists the steps in the Teams admin center the same way.
- **Notifications:** New page under Integrations that configures how Belvedere sends email: through Microsoft 365, from one mailbox in the tenant, or through an SMTP server over STARTTLS, implicit TLS or, for a relay that supports no encryption, unencrypted, with a username and password where the server requires authentication. Email is disabled until it is configured there.
- **Notifications:** Send test email sends a message to the entered recipient and shows the result: sent, rejected for that address, or the reason no email is sent. Emails include the organization name, its accent color and, where the logo is a PNG or GIF of at most 200 KB, the logo. They are designed to display correctly in Outlook, Gmail, Apple Mail and other email clients, in light and dark mode.
- **Microsoft 365:** Email requires no Microsoft Graph permission. The app registration is assigned the Exchange Online application role Application Mail.Send, scoped to the one mailbox email is sent from, and `docs/MICROSOFT365.md` has the commands that assign it. If the app registration holds the Microsoft Graph permission `Mail.Send`, which allows sending as any mailbox, the page shows a warning.
- **Notifications:** While email is enabled, a guest's Host is notified by email. The Host selected for an expected guest is notified when the guest is registered and again when the guest checks in; the confirmation after registration states this. For a guest who was not expected, the one person at the site whose name matches the Host the guest entered is notified. A user who registers a guest for themselves is notified of the arrival only. A notification includes the guest's name, the company, the site, the date or time and who registered the guest, and never the guest's email address, the U.S. person answer or the purpose.
- **Auditing:** New page under Integrations that forwards the service log to a syslog server: every line as it is written, as an RFC 5424 message over TLS, or over TCP or UDP for a syslog server that supports nothing else. The log includes every sign-in, every staff action and a daily record of the visit log's latest hash, and never a guest's name. The page configures the syslog server's hostname, port and a CA certificate for a private CA, and shows whether the syslog server is accepting messages.
- **Auditing:** An unreachable syslog server does not slow the service. The most recent 1,000 messages are queued for it, and when it is reachable again it receives a message stating how many were dropped. After five minutes an alert banner is shown on every Administrator's pages. The local service log is not affected.
- **Auditing:** Enable SharePoint visitor log writes every visit to a SharePoint list. A check-in creates a list item within one minute, with the fields of the visits export, and the item is updated when the visit is checked out or closed. Belvedere never deletes list items: when a visit's details are purged locally, the item is flagged and keeps its values, and retention follows the tenant's policies. Visits from before the visitor log was enabled are not written.
- **Auditing:** The list is created in the tenant, and `docs/MICROSOFT365.md` has the commands that create it and that grant the app registration the `Sites.Selected` permission with a write grant on the one site. Saving verifies the list and names any missing column, and Verify list checks it again. While SharePoint rejects a visit, every later visit is pending and is written in order, and an alert banner is shown on every Administrator's pages.
- **Sites:** Each site has a front desk email address. It is notified of the arrival of a guest whose Host has no email address known at the site: a name that matches no one, a name that matches two people, or a person without an email address. Without it, such an arrival is not notified to anyone.
- **Notifications:** Alert email address (optional). Changes to alerts are emailed to it within about one minute: alerts raised, cleared and still active, in the words of the alert banners. Alerts already active when the address is set are not emailed.
- **Notifications:** Enable Teams notifications. A guest's Host receives a notification under Activity in Teams, with a banner, when the guest is registered for them and again when the guest checks in, in addition to email or without it. Notifications reach the users the Teams app from the Microsoft 365 page is installed for, and `docs/MICROSOFT365.md` has the steps. The confirmation on the Expected Guests page states how the Host is notified.
- **Notifications:** Send test notification sends a notification to the signed-in account in Teams and shows the result: sent, or which step in Teams is still required.
- **Notifications:** A user that Teams rejects because the app is not installed for them does not delay other notifications and raises no alert. The page shows the number of users Teams rejected in the last seven days. While Teams is unreachable or rejects Belvedere, an alert banner is shown, the alert email address is notified, email delivery continues, and delivery is retried every minute.
- **Notifications:** A notification is sent within one hour of the event or discarded, and nothing from a period while email was disabled is sent later. A message the server rejects for its recipient is skipped. While the server is unreachable or rejects Belvedere, no email is sent, an alert banner is shown on every Administrator's pages, and delivery is retried every minute.
- **Expected Guests:** The Host is selected from the people at the site. The form lists each person by name with their username or email address, so that two people with the same name can be distinguished, and the list shows the selected Host. A name that matches no one at the site is saved as entered. A name that matches two people is rejected until one is selected from the list.
- **Users:** Every account shows its email address. A directory account has the directory's address, synchronized daily. A local account has the address an Administrator enters when adding the account or under Edit in the User Accounts table.
- **Authentication:** Entra ID has a suggestion group per site, by object ID, whose members that site's kiosk suggests as hosts. A site with a suggestion group in both directories suggests the members of both, and a person in both once.

### Changed

- **Account:** The current password or a verification code can be checked 5 times in 10 minutes on the Account page, the same limit as at sign-in. The limit was 20. A new password that is rejected for its length or because the two entries differ does not count.
- **Staff pages:** All staff pages, messages and notification emails use standard administrative terminology. Three pages are renamed: Sign-in is now Authentication, Verify is now Visit Log Integrity (Integrity in the navigation), and Your Account is now Account. The navigation groups are Check-in, Data, Access, Integrations, General and System; Check-in was Lobby, Data was Record and General was Installation. Page addresses are unchanged.
- **Expected Guests:** The employee a guest visits is labeled Host on every form, list, export and message.
- **Authentication:** Entra ID assigns roles by membership of two groups, entered by object ID, as Active Directory does. Nested group members are included, and a member of both groups is an Administrator.
- **Users, Authentication:** Members of the two Entra ID groups are listed on the Users page before their first sign-in, as Active Directory members are, so sites can be assigned to a Host in advance. They are synchronized daily, when the Authentication page is saved, and with the Sync directories button, which replaces Sync Active Directory and synchronizes every enabled directory. A directory that fails does not stop synchronization of the other.
- **Users:** A user who signed in through Entra ID before this update keeps their account, sites included, from their next sign-in. Until then the first synchronization may list them twice; the sign-in merges the two rows.
- **Authentication:** Directory synchronization stores each person's email address with the name: the Active Directory attribute `mail` and the Entra ID property `mail`, which `User.ReadBasic.All` already permits. People at a site are counted as people: a person listed in both directories counts once where the user principal names match.
- **Alerts:** `/healthz` reports a new code, `mail_failed`, while no email can be sent.
- **Alerts:** The alert banner for a failed directory synchronization names the directory. A site's two suggestion groups with more than 1,000 members combined are not synchronized, as a single group with more is not.
- **Users:** A person in both Active Directory and Entra ID has one account, whichever they sign in through: one row with both sign-in methods and both usernames, and one set of sites. The two are matched by user principal name where both directories have the same one, and exactly by the account's security identifier where the Entra ID token includes it. Existing duplicate rows for such a person are merged at the next directory synchronization or the person's next sign-in. The row that has signed in is kept, with the sites of both, and stays disabled if either row was disabled.
- **Authentication:** To match people whose two directories name them differently, add the optional claim `onprem_sid` to the ID token of the Entra ID app registration. Without it, accounts are matched only where the user principal names match.
- **Users, Authentication:** Saving the Authentication page and Sync directories report how many accounts synchronization merged.
- **Account:** Two-factor authentication is offered to sessions that signed in with a password. A person in both directories who signed in with Microsoft is not asked for Belvedere's two-factor authentication.
- **Log:** `"joined_user"` names the row removed when a sign-in merges two rows, and `"signed_in"` the source of that sign-in. `"m365"` names the action taken on the Microsoft 365 page, and `"notifications"` the action taken on the Notifications page. An email that was not sent is logged as `"mail_error"`, without the recipient address. A message to a person or to the alert email address is identified by `"message"` (`scheduled`, `arrival` or `alerts`), with its visit or expected guest entry and its site.
- **Backups:** The SSH and SMB fields are labeled Hostname and Username, as on the other pages.
- **Visits, Dashboard:** A page of the newest visits is read in index order for a single site as well. The Dashboard of a site with few visits no longer reads the entire visit log on each refresh.
- **Staff pages:** The buttons in the rows of the Expected Guests, Kiosks, Sites, and Users lists name their row for assistive technology, and the column that holds them has a heading.
- **Updates:** An update that receives no data from the repository ends within one minute and reports a failure. A stopped container ends a running update with a recorded result. A release whose scripts the shell cannot parse is not switched in.
- **Log:** Saving the Authentication, Microsoft 365, Notifications, Auditing, and Backups pages is logged as `"changed"`. A request Microsoft rejects is logged with its status and error code only, as in `Microsoft returned 403 accessDenied`; the Test connection result adds Microsoft's message as `"m365_detail"`. The reply text of an SMTP server is not logged, only its reply code.
- **Auditing:** A connection that the syslog server closes within five seconds counts as a failed attempt, so a server that accepts every connection and closes it is retried at most every 30 seconds and raises the alert after five minutes. One round of the SharePoint visitor log is limited to 20 seconds.
- **Notifications:** Email set to Microsoft 365 without a configured app registration raises the `mail_failed` alert. A successful Send test email or Send test notification clears the corresponding alert at once.
- **Expected Guests:** A person of another site selected from the Host list is rejected with a message that names both sites.
- **Staff pages:** Text stays on one line. Column headings, table cells, labels, tags and buttons no longer wrap, and help text is shortened to one sentence per line. A table wider than its card scrolls sideways. A label names the setting only: Temporary password, Front desk email (optional).
- **Backups:** The notice that visit data is stored only on this server, and the setup checklist step Configure external backups or auditing, are cleared by an SSH or SMB backup destination or by auditing: syslog forwarding or the SharePoint visitor log.
- **Microsoft 365:** The Permissions table has a column for the feature that uses each permission, a column for the access it grants, and a one-word status: Granted, Missing, Required, Remove, Granted, not in use, or Not in use.
- **Auditing:** The required columns of the SharePoint list are shown as a tree under the list name, one column per line: internal name, type, and content.
- **Updates:** The update output is rewritten for reading. A step is one line (`Building v1.2.3`), a result is a sentence (`Built v1.2.3 in 40 seconds.`), a stopped update names its step after `ERROR:`, and the last line is Update completed, Update failed, Update check completed, or Update check failed. No line of the update itself exceeds 80 characters, and the package index download is no longer listed.
- **Updates:** Last Update shows when the update ended, in the date format of the other pages. Next scheduled update and its random delay are separate lines.
- **Updates:** Check for updates ends with Update check completed when it finds a release that failed previously. It ended with a failure before, although the check itself had succeeded.
- **Dashboard, Users:** The Dashboard list shows a visit of today by its time and an earlier visit by its date. The Users list shows the date of the last sign-in. The visit record and the log have the full time.
- **Users:** Edit, which opens the email address and the new password of an account, is shown for local accounts only.
- **Users:** The User Accounts table is redesigned and fits a window 1,366 pixels wide without scrolling sideways. A role or a Host's sites are saved as soon as they change, and the table's Save button is removed. The username, sign-in method, email address and last sign-in are listed under the account's name. Two-factor shows On with a Reset button, or Off. Disable and Enable take one click. Edit opens the email address and a new password field beside the row.
- **Users:** The table has a search box that filters accounts by name, username, or email address. A change made in a filtered table keeps the filter.
- **Log:** A sign-out is logged with the account that signed out.
- **Provisioning:** The messages of `provision.sh` about a certificate without its key, a mismatched pair, an unknown time zone and a failed first update are shorter.

### Fixed

- **Check-in:** A check-in could wait up to the lock wait time (5 seconds by default) when Verify, the integrity check, or a large export ran in the same minute. The checkpoint that caused the wait ran every minute; it now runs only after visit details are purged.
- **Database:** Compact reported file sizes as if the write-ahead log had been emptied when it was still in use. It now reports that the log was in use and that Checkpoint completes the operation.
- **Sites:** Add site with the code of an existing site overwrote that site's name and time zone. The form now rejects an existing code.
- **Service:** A fault in a scheduled job, for example while processing a response from a directory, could end the service at every start. The job is now logged as failed and run again one minute later.
- **Authentication:** A connection to Active Directory ends when the request that opened it ends.
- **Backups:** When a restore or reset replaces a database that could not be read, the safety copy now includes the write-ahead log, which can hold visits that are in no other file.
- **Kiosk:** A tablet that cannot reach the server asks again every minute and reloads only after the server answers. The agreement buttons do not respond twice while a signature is being sent.
- **Service:** The service start script ignored the last line of its environment file when the line did not end with a line break.
- **TLS Certificate:** Importing or generating a certificate while the stored settings were saved by a newer release showed an error page. The page now shows the reason, as the other pages do.
- **Notifications:** Send test notification rejected an Active Directory account whose username is not a user principal name, with a message that the account has no directory identity. The account is now found in Teams by the user principal name the directory provides.
- **Appearance:** Selecting a mode was confirmed as Theme saved. It is now confirmed as Mode saved.
- **Updates:** The daily start that rebuilds a release for another processor level waited up to 30 minutes while the service was down. It starts at once. An unknown argument to `visitor-update` was run as a scheduled update and is now rejected.
- **Auditing:** A purpose of more than 255 UTF-16 units, possible only with characters such as emoji, was rejected by SharePoint and held back every later visit. It is shortened for the list; the visit log keeps it whole.
- **Backups:** A snapshot that could not be moved into its place left its file in the snapshots folder.

## v0.16.0 (2026-12-15)

### Changed

- **Users:** an account of Active Directory or Entra ID shows the name it signs in with under its name, as a local account does. Two people of one name, or one person's two accounts, are told apart by it. It is filled in by the directory's next read, and for Entra ID at the account's next sign-in.
- **Users:** the Administrators of Active Directory are listed before their first sign-in, as its Hosts are. Someone in both groups is listed as an Administrator.
- **Users, Sign-in:** Sync Active Directory, a button on both pages while Active Directory is on, reads the directory's groups at once. They were read once a day and when the Sign-in page was saved.
- **Sign-in:** Active Directory takes a secondary server. A sign-in and the day's read are answered by whichever of the two answers. A read says which server did not answer, and the Active Directory alert stands until both do.
- **Sign-in:** saving the page says how many Administrators and Hosts were found under the search base. A count of 0 for a group that has members means their accounts lie outside the base.
- **Your Account:** an authenticator app files the second factor of an Active Directory account under the name it signs in with. It showed the directory's identifier for the account.

## v0.15.0 (2026-12-15)

### Changed

- **Tablet:** a tablet that is not enrolled shows a page of its own, Enroll this tablet: Belvedere's logo and colors, one field for the code from the Kiosks page, and a line that sends a guest to the host or the front desk. It said that the kiosk needs attention, which whoever was setting it up did not expect. The page an enrolled kiosk shows while no NDA text is published says so still, and no longer carries Belvedere's logo: the lobby's branding is the organization's.
- **Tablet:** About you is whole in the window of a tablet that lies on its side in an ordinary browser tab, with nothing to scroll. Two fields share a line, I am expected stands beside the title, and the US person question has its two answers beside it. The word optional stands on the line of its label. I am expected is drawn as the button it is: it was grey, as if it were switched off. A window too narrow for two fields has one to a line, as before.
- **Tablet:** a tablet's browser keeps its enrollment twice, as its cookie and as a key that no script can read out. A tablet that loses the cookie alone, because its clock jumped, its cookie file was damaged or something cleared cookies, gets a new one by itself the next time its page loads, as the kiosk it was. It asks for a code again only after the browser's data for the kiosk was cleared, which takes both, or after it was revoked. A tablet enrolled with an earlier release works on with its cookie alone and gets its key when it is next enrolled.
- **Kiosks:** clearing a tablet's cookies no longer ends its access. Revoke does, at once, as before.
- **Staff Sign-in:** a refused sign-in is said in the page, over the form, and stays there. It was a notice in the window's corner, over the picture, that went after 15 seconds. It reads Incorrect username, password or code, as the field is labelled.
- **Your Account:** turning the second factor on asks for the account's password beside the code, and an account of Active Directory enters its username and password. A session left open at a desk can no longer enroll someone else's phone.
- **Verify:** a recorded head that the record does not contain is said with both of its readings: the record was rewritten or cut short since, or the head entered is not the one that was written down.
- **Visits:** a search by date over every site, and its export, read the check-ins of those days alone. They read every check-in ever recorded, which grew slower with the record.
- **Web Server, Updates:** an installation that is set back to an older release than the one that last saved these pages' choices leaves them alone: nothing is changed, no update starts by itself, and the pages say why. This holds from this release on.
- **Log:** the line of a tablet's request that brought a cookie the service does not know says so, `"cookie":"unknown"`. A tablet that asks for a code again is so told apart: its enrollment was ended here, or its browser lost the cookie.

### Fixed

- **Tablet:** a tablet whose browser was led to the kiosk's page from elsewhere, by a link, by another app or by a redirect, got the page that asks for an enrollment code, though it was enrolled, and stayed on it until someone loaded the page again. Its cookie now comes along on every way of arriving.
- **Staff Sign-in:** an account of Active Directory had ten tries at its password in ten minutes where the limit is five: five under its short name and five under the name with the domain. The tries of one person are one count now.
- **Web Server, Updates:** after a request file that could not be read was removed, the defaults were not applied and the problem stayed on the pages until something else was changed. They hold within the minute now, as the README says.

## v0.14.0 (2026-12-14)

### Changed

- **The application is named Belvedere.** Where no organization's name is set, the pages and their titles say Belvedere, where they said Visitor kiosk. A second factor enrolled from now on is filed under Belvedere in the authenticator app; one enrolled before keeps its name and works as before. A restore refuses a file that is not a Belvedere database, and the service in the container is named Belvedere. The repository on GitHub is `agentoranger/belvedere`. A kiosk keeps the address it was set up from, which GitHub leads to the new one, and a new kiosk is cloned from the new address. The license names Belvedere, with its terms as they were. A backup key made from now on is labelled belvedere, and a signing request is downloaded as `belvedere.csr`. The binary, the paths, the settings and the backup files keep their names, so an installed kiosk needs nothing done.
- **Staff pages:** the application's logo, a penguin beside the name Belvedere, stands at the head of the navigation, with the organization's name under it. The badge and the words Front desk are gone.
- **Staff Sign-in:** the page is new, and so are the pages a refused sign-in leads to. On the left is the form, under the organization's name and the title Staff Sign-in, with larger fields and no card around it, and the right half shows the application's picture, a bridge at sunset under the logo and the line At your service. A window too narrow or too low for the picture shows the logo over the form. The first field is labelled Username, where it read Name, and the field for a second factor's code Authenticator code (if required), where it read Code from your authenticator app, if your account has one. The page has the application's own colors on every installation, navy on light and pale blue on dark, and takes from the Appearance page the mode and the corners and nothing else. What the form takes and does is as it was.
- **Every page:** the browser's icon is the penguin, in a drawing for a light browser and one for a dark one.
- **Tablet:** the page a kiosk shows when it needs attention carries the logo. The page a guest uses is as it was.
- **Updates:** the changelog link leads to the release's page on GitHub, which every release has from this one on, with its section of this file.
- **Staff Sign-in:** the log names the account of every refused sign-in that was for one. What was typed for a name no account has is not written down. A page that refuses a sign-in or reports an error links back to where to go on.
- **Visits, Backups:** the export and the snapshot's download start from these pages. A link to either from another site is answered Not Allowed.
- **Appearance:** the red, the green and the amber of a notice and of a status are mixed so that they read on a palette of your own, whatever its surface, as they do on the ready-made themes.
- **Setup:** `/etc/visitor/repository` is readable by root alone, since an address can hold a password. Provisioning run again closes the file of an installed kiosk, and says of a certificate and a key that are no pair which of the two it could not read.

### Fixed

- **Verify:** a second check-in event for a visit, or a second publish event for an NDA version, is a problem Verify names. Whoever can write the database file could add one to make the record commit to other details or another text.
- **Backups:** a restore over a database that cannot be read is no longer dropped at the start. The restore event then names no earlier head, the tablets enroll again, and the log says so.
- **Backups:** a snapshot that fails leaves no half-written file with guests' details in the data directory.
- **Updates:** an update run that could not be started is said on the Updates page, where it was only printed for nobody to read. After a release that did not answer healthy was rolled back, the page names the step the run did not get past.
- **Sites:** in a time zone whose clock skips midnight on the day its summer time starts, a guest who checked in during the hour before is closed that night, where the visit stayed open a day longer.
- **Sign-in:** a name that Entra ID or Active Directory gives a person is cleaned as a typed line is, and cut to a name's length. A tablet suggested a host whose name the check-in then refused, for a character nobody sees or for its length.
- **Sign-in:** a save that waits for a slow directory is given the time it needs.
- **Tablet:** an email address is held to the rule of every other field, so one with a character nobody sees is refused.
- **Appearance:** a logo or a background that cannot be read leaves its place empty, where it kept the service from starting. An upload that is cut off is answered as one.
- **Staff pages:** the keyboard's place on a checkbox or a radio button shows. A long name in the navigation's account line is cut short, where the navigation scrolled sideways. A row under the pointer keeps the edges of its fields. On a phone the pages are as tall as the window is, and the sign-in's picture is fetched only where it is shown.
- **Tablet:** a name of one long word breaks and no longer widens a list.
- **Setup:** a line of `visitor.env` whose name is no setting's is warned about and left out, where it kept the service from starting. An update run whose build failed removes its work first, so a full disk does not stop the next run.

## v0.13.0 (2026-12-13)

### Added

- **Expected Guests:** a Host can enter the guest's email address when registering them. The visit has it without the guest typing it; the tablet does not show it, and an address the guest types there is the one kept.
- **Agreements:** the heading over the agreement on the tablet can be set, on the Agreements page. It is Our confidentiality agreement until an Administrator enters another, and an empty one brings that back.
- **Expected Guests:** a Host can answer the US person question for a guest when registering them, Yes or No, or leave it to the guest as before. A guest whose host answered is not asked on the tablet: a tap on their name under I am expected leads straight to the agreement. The tablet is not told the answer. An entry gives its answer and its email address only to the name it holds: a guest who types another name over it is asked the question.

### Changed

- **Staff pages:** one set of words on every page. A person who visits is a guest, and what a guest checks in at is a kiosk. A visit has a Status, and an open visit reads On site. A guest entered ahead is registered: Register guest, Visit date, Registered by. Check-in and Check-out name the columns, and US person is written U.S. person. The page a guest uses reads as before.
- **Staff pages:** Home is Dashboard and NDA text is Agreements, and titles and headings are in title case: Visit Record, Expected Guests, Web Server, Your Account, Sign In. The navigation still says Expected.
- **Staff pages:** a day reads Dec 13, 2026 and a moment Dec 13, 2026, 12:37:02 AM EST on every page. An expected guest's day was written 2026-12-13, a certificate's days with the month in full, the Dashboard's day with its weekday, and a moment without the comma.
- **Dashboard:** the three numbers are Currently on site, Checked in today and Still expected today. The Recent Visits card is Overview: every guest on site now and every guest still expected today, in one list. A list of fewer than twelve lines is filled with guests expected on the days ahead and the latest visits that ended, so a day without a check-in is not an empty card. Today by Site is Site Summary.
- **Visits:** the filters are Start date and End date, and the button is Export CSV. In the exported file an open visit's state reads On site where it read Open, and a visit closed at midnight reads Closed by system. The file's columns and their names are as they were.
- **Expected Guests:** the page opens with two sentences on what registering a guest does. Its notices read Guest registered and Registration removed.
- **Staff pages:** every action answers the same way: with its page, and one notice over the top corner that says what was done or what is wrong. Expecting a guest and taking one off the list, revoking a kiosk, publishing an NDA text, saving the backup settings, Back up now, closing a visit, dismissing the checklist, making a self-signed certificate, Update now and Check for updates used to answer with the page and no word. What was wrong with a guest's form, a kiosk's label, an NDA text, a recorded head, the backup settings, a restore, a search or a sign-in used to stand inside the page. A button pressed for what is no longer there (a guest, a kiosk, a site, a user, a visit that is closed already) answers on its page, where it used to lead to a page of its own, and so does a sign-in through Microsoft that did not complete: on the sign-in page.
- **Staff pages:** what a page answers is shorter and in conventional words: Settings saved, Incorrect name, password or code, The label must be 1 to 50 characters. Most answers fit one line of the notice, and the same thing reads the same on every page (two-factor authentication, theme, expired, members, is required). The alerts on an Administrator's pages and what the web server's own run answers are reworded the same way.
- **Staff pages:** what a page says of the last thing done goes by itself after 15 seconds, and waits while the pointer rests on it. What has to stay until it is read stays in the page: a Verify report, and that no NDA text is published.
- **Staff pages:** an action is said once, by the notice. The Web Server, TLS Certificate and Updates pages no longer add "A change is waiting to be applied" under it. What a save of the Sign-in page learned of Entra ID and Active Directory is in the notice and no longer in lines of its own, and a save that found a source wrong is a problem notice, though the settings are stored. What an uploaded certificate lacks is in the notice as well.
- **Backups:** Last Backup shows where the file lies at its destination, with its full path, in place of the file's name alone. A backup made by an earlier release shows its name until the next backup.
- **Updates:** the Last Update list ends with a link to the running release's changelog on GitHub. A kiosk that follows a repository elsewhere shows none.
- **Updates:** the update output is a dark box in a dark palette as well. It was white there.
- **Backups:** the Restore and Reset buttons are filled red, in the light and the dark palette of every theme.
- **Updates:** the random delay before a scheduled run is a choice on the Updates page, beside the time of day: none, up to 15 or 30 minutes, up to 1 or 2 hours. It stays at 30 minutes, what it always was, until someone changes it.
- **TLS Certificate:** the Certificate page is named TLS Certificate and worded in PKI's usual terms: Active Certificate with Subject, Subject Alternative Names, Issuer, Validity Period (the last day and the days remaining), Public Key and Signature Algorithm in rows of their own, Certificate Chain and OCSP Stapling; Import Certificate with Validate and install; Generate CSR, Download CSR, Copy CSR and Discard CSR; Generate and install for a self-signed certificate, a colored button now. A Copy button in a row of buttons has their size. Its notices and refusals say private key, CSR, certificate chain, hostname and IP address. The notice of a kiosk without backups reads "Backups are disabled. Visit records are stored locally only."
- **Staff pages:** a list that opens is drawn like the other fields, the same in every browser.
- **Staff pages:** Sign out leads to the Sign In page.
- **Updates:** the update run asks whether the service is healthy under the name the web server is held to, else under `localhost`, as root's own run does. It used to take a name from the settings file, which only seeds a new installation.
- **Speed:** the purge reads the kept details once and again only when the oldest of them is due. It read all of them every minute, a look that grew with the retention period.
- **The look:** quiet text is mixed to a contrast of 4.5 on everything it lies on, and the edge of the tablet's fields and buttons to 3, in every ready-made theme and in a custom one. Where that changes a color, it comes out a little stronger.

### Fixed

- **Backups:** after backup settings that could not be read at a start, saving the Backups page ends the alert, and a new schedule backs up within the minute. The alert stayed until a backup succeeded, and the first backup waited up to an hour.
- **Restore:** a restore onto a new installation is in the record whatever the snapshot ends with. A snapshot made right after such a restore, restored onto another new installation, left no event of it. A safety copy that could not be finished, on a full disk, is removed and no longer left behind.
- **Database:** what an integrity check finds stays on the page until the next action, with a short notice beside it. The findings were the notice itself, which goes after 15 seconds. The check no longer keeps a check-in waiting while it reads.
- **Tablet:** a guest who goes Back from the agreement and continues with the same details is the same visit. A check-in whose answer was lost on the way could be stored a second time that way.
- **Staff pages:** a page that was renewing itself at the moment of an action no longer shows its old state over the action's answer, as the Dashboard could after Sign out.
- **Staff pages:** a notice with the same words as the one before it shows again.
- **Verify:** the note above the two fields no longer runs into their labels.
- **Sign-in:** a test of the directory that fails names the reader's password or the certificate only where that is what failed, and no longer where the directory's own message happened to hold the word.
- **Staff pages:** a name too long for the foot of the navigation is cut short for an account with a password too, and Update now no longer darkens under the pointer while a run goes.

## v0.12.0 (2026-12-12)

### Added

- **Updates:** the output is a console. It shows a run from the moment Update now is pressed, adds each line as the run writes it, stays at the newest line, and holds one run: the one under way, or the last. Copy takes its text. A run under way is named beside Last run started, and nothing on the page moves when it starts or ends.
- **Staff pages:** a button that cannot be taken back asks first (revoking a kiosk, removing a site or an uploaded file, resetting a second factor, publishing an NDA text, dropping a signing request, restarting the service), and a form with changes asks before it is left behind.
- **Staff pages:** a Copy button beside the values that are copied by hand: the redirect URI, the backup's public key, the chain head, the certificate's fingerprint, the signing request.
- **Home and Kiosks:** the numbers of the day renew themselves, and so does the list of kiosks while a tablet has yet to enter its code. A change that waits for the container's own run shows its outcome by itself.
- **Record:** a published NDA text is part of the chain. Publishing appends an event that names the version and holds the digest of its text, and Verify holds every text to its event, so a text changed in the database file is found. The texts published before this release get their events when it first starts.
- **License:** Apache License 2.0 with the Commons Clause. Free to use, change and share; not to sell.

Every staff page works as before in a browser with JavaScript turned off.

### Changed

- **Sign-in:** what a page asks for by itself does not count as use of the session, so a screen left open still signs out after 30 minutes.
- **Sign-in and Web server:** the fields of a source that is switched off, and the TLS 1.2 suites while TLS 1.2 is off, are shown dimmed. They are saved as before.
- **Updates:** Update now and Check for updates go through the same steps, so Update now with nothing newer takes about a second, and a check also asks the service whether it is healthy.
- **Updates:** on x86-64 a release is built for the processor of its own container. The update run after the one that brings this release builds it once more for that reason, which restarts the service. A container moved to a host with a lesser processor builds its release again by itself within a day, or at once with `visitor-update --now` as root.
- **Sites, Settings, Appearance and Users:** a site's name, the organization's name, the welcome message and an account's name are refused when they hold a character that cannot be shown, as a guest's fields and a tablet's label already were.
- **Speed:** the minute's housekeeping opens a write transaction only when there is something to close or purge, and the Home page counts in the database.
- **Speed:** root's run each minute writes a file only when what it holds would differ. It wrote two of them every minute.
- **Web server and Certificate:** the time beside a problem of the container's own run is when the problem was first reported, not the last minute.
- **Appearance:** the mode has a card of its own: Light mode, Dark mode or Follow Device, each saved at once by its button. A ready-made look and the custom theme leave the mode as it is set. An installation whose look was never saved is light on every device from now on; it followed the device before.
- **Appearance:** shorter words. The buttons read Save theme, Save message, Save background, Upload logo and Replace logo, the logo cards are named for their mode, the fill of an icon is Icon fill opacity, and three explanations are gone.
- **Appearance:** the custom theme's colors, corners, icons and icon fill are saved as they are changed. Save theme is there only for a browser with JavaScript turned off.
- **Every page:** color is spelled that way throughout.
- **Staff pages:** a button no longer loads the page again. Its answer is shown where the page stands: the page keeps its place, the cursor stays on the button, what was typed into another form stays, and a new look arrives without a moment between the two. What a page says of the last thing done lies over the top right corner of the window, in sight wherever the page is read. With JavaScript turned off every page works as before.

### Fixed

- **Updates, Web server and Certificate:** root's run starts every minute. It started every other minute, so Update now, an uploaded certificate or a change of the web server could wait a minute where the pages promise seconds.
- **Updates:** Update now and Check for updates work again after `request.json` was removed, which is the way back from choices of the web server that shut everyone out. Both did nothing until they had been pressed as often as before the removal.
- **Settings:** a retention period or a public address that an Administrator cleared no longer comes back from the settings file at the next start. An installation that has such a file takes its values one last time when this release starts: look at Settings once after the update.
- **Home and Expected:** on the day a site's clock skips midnight, which is the day summer time starts in a zone that changes at midnight, the site's day is that day. Home counted the day before, and the night's clearing of expected guests named it.
- **Tablet:** a check-in sent again under the id of a stored visit is answered with the host that request names. It was answered with the stored visit's host.
- **Backups:** a backup that was cut off, by a restart of the service or a browser that left, is no longer recorded as a failed backup and raises no alert. It stays due.
- **Backups:** the Reset card and the page after a reset say that every account is removed and that the first account, `admin` with the default password, is there again.
- **Sites:** removing a site closes the visits that are still open there, as closed by the system. They stayed open for good.
- **The record:** a record that cannot be read to its end, such as an event whose stored time is no time, no longer keeps the service from starting. The banner says that the record failed its check, and Verify names what it could not read.
- **Restore:** an uploaded file is held to the kiosk's schema in every table, index and trigger, whatever its name. A trigger or an index named like one of SQLite's own was passed over before.
- **Restore and reset:** a restore over a database with a damaged page goes through, where it was dropped at the restart because the safety copy could not be made. A restart that is stopped while it applies a restore or a reset keeps it for the next start.
- **Account:** an account that still has to choose its password cannot turn a second factor on. The page never offered it one, and the form was taken all the same.
- **Certificate:** after Make it and use it the page says by itself when the certificate is served. It stood at an address that cannot be asked again, and loading it again made another certificate.
- **Home and Expected:** an Administrator of an installation without a site is told to add one. Both pages said that no site was assigned to them yet.
- **Settings:** the note on the retention period names the US person answer among what a purge takes away.
- **Tablet:** an email address needs a dot in its domain. One with a dot in its name alone, such as `jane.doe@localhost`, was taken.
- **Tablet:** a tablet whose enrollment met a problem of the kiosk returns to its own page after a minute. It asked for the form's address again, which answers no plain request.
- **Sign-in:** a read of the directory asks each group once, however many sites name it, and ends at a directory that stopped answering. It waited for such a directory once more for every site, and held up the minute's other work and a stop of the service meanwhile.
- **Setup:** a provisioning that was cut short between making the build group and the build user can be run again. It failed on the group that was there already.

## v0.11.0 (2026-12-11)

### Added

- **Updates:** Check for updates, which looks for newer packages and a newer release without installing anything.
- **Updates:** the output of an update run or a check is shown on the page while it runs, and afterwards.
- **Home:** an Administrator can dismiss the setup checklist.
- **Visits:** a US Person column.

### Changed

- **Updates:** Update now starts within seconds. Root's minute run stays for its minute and acts when the page asks, where it used to wait for the next minute.
- **Updates:** the web server holds a request for up to 15 seconds while the service restarts, so a release is a pause for a tablet or a staff page and not an error.
- **Backups:** a restore keeps the kiosks of the installation as they are. A tablet enrolled here stays enrolled and a revoked one stays revoked, so no kiosk is registered again after a restore.
- **Users:** one Save for the whole table. Sites are a list with check marks, and every row has the same buttons, disabled where one does not apply.
- **Visits:** the columns are Name, Company, US Person, Site, Host, Check in, Check out and State, and the name opens the record.
- **Staff pages:** they use the width of the window. The cards of Sign-in, Settings and Web server flow into two columns.
- **Wording:** the setup checklist and the headings of the Updates and Database pages use conventional terms, such as Deployment Status, Last Update, Update Schedule, Maintenance and Integrity Check.

### Fixed

- **NDA text:** the staff page shows the text as the tablet shows it, line for line.

## v0.10.1 (2026-12-11)

The first public release.
