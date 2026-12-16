# Changelog

What each release changed, for whoever runs a kiosk. The newest release is first. A kiosk moves to a release by itself on its next update run, or at once with Update now on the Updates page.

## Unreleased

**Sign in with Microsoft is off after this update until it is set up again.** Entra ID is reached through an app registration that proves itself with a certificate, and gives the role by two groups. The issuer, the client ID, the client secret and the two app role values of the Sign-in page are no longer used, and the stored client secret is deleted. Local accounts and Active Directory sign in throughout. To turn it on again: set up the registration on the new Microsoft 365 page, then name the two groups on the Sign-in page. `docs/MICROSOFT365.md` has the steps in the tenant.

### Added

- **Microsoft 365:** a page for the one app registration this installation reaches Microsoft 365 through: the cloud (commercial and GCC, GCC High, or another by its addresses), the tenant ID and the application ID.
- **Microsoft 365:** the registration has no client secret. Make certificate makes a key, which never leaves the installation, and a certificate of two years to download and upload to the registration. The next certificate is made beside the one in use and takes over at the first check Microsoft accepts it at, so a renewal has no gap. A banner says 30 days ahead that the certificate ends.
- **Microsoft 365:** the page lists the application permissions the installation uses, `GroupMember.Read.All` and `User.ReadBasic.All` for Entra ID, and says of each whether the registration was granted it. A permission the registration holds that nothing here uses is listed as more than Belvedere uses. Check the registration asks Microsoft now.
- **Microsoft 365:** the page hands out a Teams app for the registration, as a file to upload in the Teams admin center. The app can put a notification into the activity feed of the people it is installed for and nothing else: it reads nothing, has no tab and no bot, and Entra ID grants nothing for it. A registration that holds the Graph permission `TeamsActivity.Send`, which reaches everyone, is told so on the page.
- **Microsoft 365:** another cloud takes a third address, where its Teams is.
- **Notifications:** a new page under Integrations sets how this installation's messages leave: through Microsoft 365, as one mailbox of the tenant, or through an SMTP server over STARTTLS, TLS or, for a relay that offers nothing else, no encryption, with an account where the server asks for one. Email is off until it is set up there.
- **Notifications:** Send a test message sends one to an address you type and says what came of it: sent, refused for that address, or why no message leaves. The message has the organization's name, its accent color and, where the logo is a PNG or a GIF of at most 200 KB, its logo, and is built to display well in Outlook, Gmail, Apple Mail and other readers, in light and in dark.
- **Microsoft 365:** email needs no permission of Microsoft Graph. The registration is given Exchange Online's role Application Mail.Send for the one mailbox messages are from, and `docs/MICROSOFT365.md` has the lines that give it. A registration that holds the Graph permission `Mail.Send`, which allows sending as everyone, is told so on the page.
- **Notifications:** while email is on, the person a guest visits is told by email. A person chosen for an expected guest is told when the guest is entered, and again when the guest checks in; the page says so when the guest is registered. A guest who was not expected is told to the one of the site's people who has the name the guest gave. Whoever registers a guest for themselves is told of the arrival alone. A message names the guest, the company, the site, the day or time and who registered the guest, and never the guest's address, the answer to the US person question or the purpose.
- **Auditing:** a new page under Integrations forwards the log to a syslog collector: every line, as it is written, as a message of RFC 5424 over TLS, or over TCP or UDP for a collector that offers nothing else. The log has every sign-in, every action of the staff and each day the head of the record, and never a visitor's name. The page takes the collector's name, its port and the certificate of a private authority, and says whether the collector takes the log.
- **Auditing:** a collector that is away slows nothing. The last 1,000 lines wait for it, it is told how many it did not get when it is back, and after five minutes a banner on every Administrator's page says that it is away. The log on the installation stays whole.
- **Auditing:** Write every visit to a list in SharePoint. A guest's check-in makes an item within a minute, with what the export of the visits has, and the item follows the visit as it is checked out or closed. Nothing is removed from the list from here: when a visit's details are purged on the installation, the item is marked and keeps its text, and the tenant decides how long it stays. Visits from before it was turned on are not written.
- **Auditing:** the list is made in the tenant, and `docs/MICROSOFT365.md` has the lines that make it and that give the registration its right: the permission `Sites.Selected` and a grant to write on the one site. Saving finds the list and names any column it lacks, and Check the list asks again. While SharePoint does not take a visit, every visit after it waits in order, and a banner on every Administrator's page says so.
- **Sites:** a site has a front desk address. It gets the arrival of a guest whose person visited is nobody the site has an address for: a name nobody has, a name two people have, or a person without an address. Without it such an arrival is told to nobody.
- **Notifications:** an alerts address. A change of the alerts is mailed there within about a minute: what was raised, what was cleared and what still stands, in the banner's words. Alerts that stand when the address is set are not mailed.
- **Notifications:** Tell people in Teams. The person a guest visits gets a notification under Activity in Teams, with a banner, when the guest is registered for them and again when the guest checks in, beside the email or without it. It reaches the people the Teams app of the Microsoft 365 page is installed for, and `docs/MICROSOFT365.md` has the steps. The Expected Guests page says by which ways a person is told.
- **Notifications:** Send a test notification to my Teams sends one to the account you are signed in with and says what came of it: sent, or which step in Teams is still owed.
- **Notifications:** a person Teams refuses, because the app is not installed for them, holds nobody up and raises no banner. The page counts the people Teams refused in the last week. While Teams itself cannot be reached, or refuses the installation, a banner says so, the alerts address is told, email goes on leaving, and each minute tries again.
- **Notifications:** a message leaves within an hour of what it tells or not at all, and nothing from a time while email was off is told later. A message the server refuses for itself is passed over. While the server cannot be reached or refuses the installation, no message leaves, a banner on every Administrator's page says so, and each minute tries again.
- **Expected Guests:** the person visited is chosen from the people of the site. The form offers each by name and, beside it, their sign-in name or address, so that two people of one name are told apart, and the list shows who was chosen. A name that is nobody's of the site's people is kept as it is typed. A name that two of them have is refused until one is chosen from the list.
- **Users:** every account shows its email address. A person of a directory has the directory's, which the day's read brings. A local account has the one an Administrator enters, with the account or in the table.
- **Sign-in:** Entra ID takes a group per site, by its object ID, whose people that site's tablet suggests. A site with a group in both directories suggests the people of both, and someone in both once.

### Changed

- **Sign-in:** Entra ID gives the role by membership of two groups, named by their object IDs, as Active Directory does. Members of groups inside them count, and someone in both is an Administrator.
- **Users, Sign-in:** the people of Entra ID's two groups are listed on the Users page before they first sign in, as Active Directory's are, so a Host can be given their sites ahead of time. They are read once a day, when the Sign-in page is saved, and by the button, which is now Sync directories and reads every directory that is on. A directory that fails does not stop the read of the other.
- **Users:** a person who signed in through Entra ID before this update keeps their account, sites included, from their next sign-in on. Until then the first read may list them a second time; the sign-in makes the two one.
- **Expected Guests:** the field Host is Person visited, and the list's column is Visiting.
- **Sign-in:** the read of a directory keeps each person's address beside the name: Active Directory's `mail`, and Entra ID's `mail`, which `User.ReadBasic.All` already allows. A site's people are counted as people: someone both directories name is one of them where the user principal names agree.
- **Alerts:** `/healthz` has a new code, `mail_failed`, for the time no message leaves.
- **Alerts:** the banner of a directory that was not read names the directory. A site's two groups that have more than 1,000 people together are not read, as one group with more is not.
- **Users:** a person who is in Active Directory and in Entra ID is one account, whichever they sign in through: one row with both sources and both sign-in names, one set of sites. The two are tied by the user principal name where both directories have the same, and exactly by the account's security identifier where an Entra ID token carries it. Two rows such a person already has become one at the directory's next read or the person's next sign-in. The row that has signed in stays, with the sites of both, and stays disabled if either was.
- **Sign-in:** to tie people whose two directories name them differently, add the optional claim `onprem_sid` to the ID token of the Entra ID registration. Without it they are joined where the principal names agree.
- **Users, Sign-in:** a save and Sync directories say how many accounts the read joined.
- **Your Account:** the second factor is offered to a session that signed in with a password. A person of both directories who signed in through Microsoft is not asked for one of Belvedere's.
- **Log:** `"joined_user"` names the row that went when a sign-in joined two, and `"signed_in"` the source of that sign-in. `"m365"` names what was done on the Microsoft 365 page, and `"notifications"` what was done on the Notifications page. A message that did not leave is `"mail_error"`, without the address it was for. A message to a person or to the alerts address is named by `"message"` (`scheduled`, `arrival` or `alerts`), with its visit or entry and its site.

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
