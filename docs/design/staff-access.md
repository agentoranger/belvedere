# Staff access

## Requirements (**must**)

- **Two roles.** An Administrator has access to everything, at every site. A Host has access to the visits, the export and the expected guests of their assigned sites, can close an open visit there, and nothing else. Every route declares the role it requires.
- **Three sign-in sources:** Entra ID, Active Directory and local accounts. An Administrator turns the first two on and off on one page. Local accounts are always available, so no setting can lock everyone out.
- **The role comes from the source, at every sign-in and every sync:** for a directory, membership (nested included) of one of two groups, both groups giving Administrator and neither a refusal; for a local account, what an Administrator sets, which applies to its sessions at once. A directory session keeps the role its own sign-in gave; a sync changes no open session, and the Users page shows the role a directory stated last.
- **An Administrator assigns a Host's sites in the app,** one person at a time; a Host with no site sees no visits. A person can be assigned once the app knows them: a local account when created, a member of a sign-in group after the directory sync, anyone else after their first sign-in.
- **The Staff Sign-in page** takes the name, the password and the second-factor code in one form. A name is looked up among the local accounts first and in Active Directory second, so a directory outage never blocks a local account and a local password is never sent to the directory.

One account for each person:

- **A person has one account, whichever source they sign in through.** An account stores at most one permanent identifier per directory (`objectGUID` in Active Directory, the object ID in Entra ID); sign-in and sync find the account by it.
- **An identifier the database does not know** (new, or removed by a sync and listed again) is attached by the first rule that applies:
  1. To the account with the same Active Directory security identifier (SID): `objectSid`, or the `onprem_sid` claim for an Entra ID account synchronized from Active Directory.
  2. To the one person with the same user principal name.
  3. To the one person whose user principal name or email address in the other directory is this account's email address, or whose email address there is this account's user principal name.
  4. Otherwise to a new account.
- A directory's list states each account's user principal name and address, so a value the list drops stops linking. A sign-in that provides no value keeps the stored one.
- **A user principal name or an address links two accounts only if it is one account's on each side:** not if two accounts of the other directory have it, not if it is a user principal name a second account of the same directory has, not if it is an address a second account of the same directory has as address or user principal name.
- **Never linked:** by display name; two identifiers from the same directory; two different SIDs, even if all else matches; a local account with any other.
- **A merge.** When a sign-in or a sync shows two accounts are one person, they merge. Kept: the one that has signed in, else (both or neither) the older. It gets the sites of both, and keeps its own second factor and email address, taking the other's where it has none. If either was disabled, the result is disabled. The role is not copied (the next sign-in or sync sets it). The other account's sessions end.
- **SIDs correct a link a name made.** Once a SID is known for each of an account's two identifiers and the two differ, the Entra ID identifier is removed and matched again as unknown. Only the first SID provided for an identifier counts; a later change unlinks nothing. Nothing else, and no page, separates linked accounts. No code reads `user_identity.unlinked`.
- **After the correction** the account keeps the Active Directory identifier, the sites and the second factor. The Entra ID identifier gets its own account with no sites; its Entra ID sessions end, and a sign-in under way gets no session for the account it left.
- **A row's `user.source` and `user.subject` are those of an identity it has;** a row that loses the identity it was created with takes those of a remaining one. An older binary after a rollback finds people by these two columns; the extra row it creates for a second identity has no identity, stays for an Administrator to disable, and is taken by its account at the next sign-in if no other row has it.

Entra ID:

- Entra ID uses the installation's single Microsoft 365 app registration, and is off while that is not set up, whatever the Authentication page says.
- Sign-in uses the OIDC authorization code flow with PKCE against the registration's tenant, validating state, issuer, audience, nonce and signature; the code is redeemed with the registration's certificate; scopes `openid profile` only.
- A person is identified by the `oid` claim; a token without it is refused.
- The two groups are identified by object ID; one Microsoft Graph call after validation returns which of them the person belongs to, at any depth. Conditional Access enforces multi-factor authentication, not the app.
- The name is the `name` claim, else the sign-in name. The user principal name is `upn` if the registration adds it, else `preferred_username`. A registration that adds the optional `onprem_sid` to ID tokens gets exact linking to Active Directory, even where the directories name a person differently.
- The directory sync lists Entra ID too: the members of the two groups and of each site's suggestion group, nested included, by display name with user principal name and email address, in pages of 999. It does not read whether an account is disabled.
- A group the tenant does not have (Graph 404) is skipped as a missing Active Directory group is. A missing permission (403) ends the Entra ID sync for that run.
- Sign out ends the session with the application, not the one with Microsoft. It also sets a `__Host-` cookie, as does the refusal of an Entra ID account that has no role or is disabled. While the browser has the cookie, a sign-in asks Microsoft for its choice of accounts (`prompt=select_account`). The next completed Entra ID sign-in removes the cookie. A session that ends by itself sets none.

Active Directory:

- LDAPS on TCP 636 by default, TLS 1.2 or newer, the certificate checked against a CA certificate an Administrator pasted; the check cannot be turned off; no StartTLS. A page holding a pasted CA certificate (Authentication, Notifications, Auditing) shows its expiry, and a save checks it only when the saved settings connect with it.
- Plain LDAP on TCP 389 may be chosen for a directory that offers nothing else; names and passwords then cross unencrypted, and the page warns while it is in effect.
- An optional secondary server shares port, connection type and CA certificate. Sign-in and sync use whichever responds, the last responder first (in memory only). A server that rejects the read-only account ends the attempt. A sign-in fails over silently; a sync tests each server, and `directory_failed` stays raised until a sync reaches both.
- The stored bind password **must** go only to servers it was entered for. A save that adds a hostname without the password is refused, or deletes the password while Active Directory is off.
- Every directory call has a five second timeout. A failure is reported by kind, never by its text.
- People are searched for under one search base only, wherever the groups are.
- The app binds as the read-only account, finds exactly one enabled user whose `sAMAccountName` or `userPrincipalName` equals the typed name (escaped for the filter), then binds as that user with the typed password. An empty password is refused before any bind: a directory treats it as an anonymous bind and returns success.
- Failed sign-ins of a directory user are counted per person (the person is found before the password is sent), after the count per typed name.
- The two groups are identified by distinguished name, and membership is queried with the matching rule that follows nested groups (**verify**: `1.2.840.113556.1.4.1941` against Active Directory itself; the lab's stand-in directory implements the rule in its own code).

The directory sync:

- The read-only account runs it daily, on every save of the Authentication page, and on Sync directories (a form of its own, saving no other field).
- One sync runs at a time. The settings of a save are in force at once; its sync waits for one in progress and then runs, even if its page is left meanwhile, so the lists follow the settings saved last. Sync directories is refused while one is in progress, and the daily sync counts it as its own.
- A sync, like a sign-in, reads the enabled members of the two groups and of each site's suggestion group, nested included, by `displayName`, with `userPrincipalName`, `mail` and `objectSid`.
- The people of the two groups appear on the Users page with their group's role; a person who has signed in gets the listed role too. A person who never signed in and is no longer listed is removed, unless an Administrator disabled the account.
- A failed sync keeps the lists unchanged and raises `directory_failed`, naming the directory. A sync that the service's stop cuts off neither raises nor clears it. One directory's failure does not stop the other's sync or sign-in.
- A site keeps its current people while either of its groups could not be read, and gets the people of both once both are read. A person both directories list with the same user principal name, or whose two entries are identities of one account, appears once, with the details of each; an email address alone never makes two people one. A site without a group, and every site while both directories are off, has only its assigned Hosts.
- **A group that does not exist is skipped.** A sync reads each group's own entry first, by distinguished name. A group without one (deleted, renamed or moved), or with more than 1,000 members, is skipped: nothing it lists changes, other groups are still read, `directory_failed` is raised, and the response names the group. While either sign-in group is skipped, no account of that directory is added, changed or removed.
- **A person's address.** A directory user's email address comes from the directory: a sync sets it and removes it once no directory lists one, a sign-in that returns none keeps it, and no page changes it. A local account's address is what an Administrator enters on the Users page. Addresses appear only on staff pages; a tablet receives only the names of a site's people.

Local accounts:

- A password is stored as its PBKDF2-HMAC-SHA256 hash, 600,000 iterations, a 16-byte random salt, using `crypto/pbkdf2`. A wrong name costs the same work and gets the same response as a wrong password; with Active Directory on, it then goes to the directory.
- **The first account (must).** At startup, a database with no users gets the local Administrator `admin` with a random password that is stored only as its hash and shown to nobody. The service gives no account a password that is known in advance. While any Administrator has a password its user did not choose, `/healthz` includes `default_password` and every Administrator page warns; an account with an assigned password reaches only one page until it sets its own.
- The last enabled local Administrator cannot be disabled, demoted or removed. An Administrator cannot change their own role or disable their own account; another Administrator can.
- **The setup code (must).** `visitor system setup`, run by root in the container, prints a setup code and ends every earlier one. `/admin/setup` exchanges it, once and within 10 minutes, for a password that the user chooses and a session: `admin` is then an enabled Administrator with that password and no second factor, and its earlier sessions have ended. First setup and the recovery of a lost password or second factor are this same exchange. Issuing a code changes no account.
  - Of several attempts with one code, one succeeds. Once a newer code was used, nothing that began before undoes it: no attempt with an older one, no sign-in with the earlier password, and, in a session that it ended, no change of a password or a second factor, no restore and no reset.
  - The code appears only in that command's output: in no log, argument or URL, and not in the output of provisioning or of an update run. What is stored is its SHA-256, by root in `/var/lib/visitor-update/setup.json` and, once it was used, by the service in the database, whose replacement by a restore or a reset keeps it used.

The second factor:

- A time-based one-time password (RFC 6238, SHA-1, six digits, thirty seconds), with the standard library. Each code is accepted only once.
- It is offered to every session that signed in with a password (local or Active Directory), and required only if an Administrator turns on the setting; then such a session without one is restricted to its account page until it has one. A session through Entra ID typed no password here and is neither offered nor required one, also for a person in both directories.
- Enrollment shows the key as a QR code and as text, and is completed by a code from it plus the account's password: a local account's own, or an Active Directory account's sign-in name and password, which the directory checks as at sign-in and which must return the same person. Turning it off requires a code. An Administrator can clear any account's second factor, their own included.
- The Account page checks a new password's length and confirmation before the current password or a code, so such a rejection uses up none of the page's checks.

Sessions and the log:

- Sessions are stored server-side by the hash of the session id, expire after 30 minutes idle and 8 hours absolute, and are carried in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`. A session dated more than a minute ahead of the clock is none.
- A page's own refresh request (marked by the browser in `Sec-Fetch-Dest`, which no script can set) is served but is not session activity, so an open page signs out after 30 minutes idle. Its line in the log has `"refresh":true`, unless the answer is an error or a redirect.
- A session holds the user, the source and, for a directory's person, the role this sign-in gave. Every request rereads the user's sites and disabled flag, and a local account's role. A directory session ends when the user no longer has an account in that directory (as when the SIDs separate the accounts).
- Every staff action and every sign-in, refused ones included, is logged with the user's identity in the request log, which records the route pattern, never the URL. A refused sign-in names an existing account; a name that matches no account is not logged. A rejected form is logged with its reason; a notice quoting a mail server or Microsoft is shown, not logged.
- A download (the export, the service log or a snapshot) that the browser marks cross-site (`Sec-Fetch-Site`) is refused with 403.
- A name from a sign-in source is validated as typed text, within the maximum name length, before use.
- The sign-in settings are files in `auth/` in the data directory (`web-server.md`). Settings not intact at startup stop nothing: both directories are off, local accounts sign in, and the Authentication page says why until it is saved.
- A snapshot carries the users' password hashes and second-factor keys wherever it goes.

## Decisions

- **There is no SAML.** Against Entra ID it does what OIDC already does, and it would add an XML signature library.
- **A sign-in is one form, with the code field beside the password.** A second page would need a half-signed-in state.
- **First setup and recovery are one command, performed by root, and no account changes until its code is used.** The running service is the only program that opens the database, so the command leaves the code's digest in a file that only root can write, and the service exchanges the code for a password. It notes a used code in the transaction that sets the password: noted before, a failure would use the code up; noted after, it would work twice.
- **Attempts with a setup code are not limited.** Nobody guesses 80 random bits in ten minutes, and a limit would let anyone on the network keep the Administrator out.
- **Active Directory has a primary and a secondary server, not a list.** Owner decision. One server makes every directory sign-in depend on one domain controller, and a list would add a table to the page for a case nobody asked for.
- **Sync directories runs the directory sync from a button on both Users and Authentication.** Owner decision. Those are the pages where a missing person or group is looked for; otherwise a person added to a group appears only after the daily sync.
- **Sync directories is refused while a sync is in progress, but a save of the Authentication page waits and then runs its own.** The sync in progress can have read the settings before the save. After a refusal its people would stay in force until the next daily sync, and joining it would give the save the result of settings it has just replaced. The button changes no setting, so the sync in progress does what it asks for.
- **A directory sync is one transaction on the write connection, each lookup reads one index, and a site's people are rewritten only where they changed.** No check-in commits until the sync ends, and without the indexes its time grows with the square of the people (0.3 to 0.8 seconds at 2,000 against 1.5 to 1.9). The indexes are partial, so each lookup repeats their not-empty condition. An installation with one directory asks once whether another knows anybody, and then looks nobody up (0.15 seconds at 2,000).
- **The directory sync lists both sign-in groups and states the role of everyone it lists.** An Administrator who never signed in would otherwise appear on no page, and a count of zero shows a wrong search base. Owner decision (2026-12-18): the Users page, and with it who counts as a site's Host, follows the directory within a day, or at once after Sync directories.
- **A directory account shows the name it signs in with, as a label that decides nothing.** Two people with one display name, or two accounts of one person, would otherwise be rows nobody can tell apart.
- **A person in both directories is one account, linked by values the directories keep the same.** Owner decision: the two directories converge on one identity per person. The SID is exact and arrives in the Entra ID token at no cost in permissions; the user principal name is what a sync of either directory sees first.
- **An email address links two accounts where nothing better does, and only where it is one account's on each side.** Owner decision: the fallback applies to every user. It covers the separate administrative account Microsoft recommends per directory, which no SID connects, and joins only the sites: each directory still decides who signs in and with which role. An identity keeps the address its own directory gave, so the match knows which directory said what. Rejected: the part of the Entra ID name before the `@`, a guess with several domains.
- **Only a SID undoes a link that a name made, and only the first SID of each identifier counts.** A sync learns no SID from Entra ID, so a name can link two accounts first, and a changed SID reaches the two directories at different times. Owner decision (2026-12-18): no page separates two linked accounts, because directory administrators alone maintain the names; a wrong link no SID contradicts stays until the database is corrected by hand.
- **When a SID separates two accounts, the Active Directory account keeps the row, the sites and the second factor.** The second factor is asked for after a password and so protects the Active Directory account, and after a wrong link nobody knows whose the sites were.
- **The exact link comes from the token, not from a Microsoft Graph query.** Learning every SID in advance needs a permission that reads every property of every user; until their first Entra ID sign-in, a person whose two directories share no name is two rows.
- **A merge keeps the row that has signed in, and either row's disabled flag.** That row is the one an Administrator assigned sites to and a session refers to, and an Administrator who disabled a person meant that person.
- **A session keeps the source and the role of its own sign-in.** Read from the account, an open session's role would change when the person signs in through another directory or two accounts are joined by mistake, and the higher of two roles would keep a person removed from one Administrators group an Administrator until the next sync.
- **A row's source and subject follow an identity the row still has.** An older binary after a rollback finds a person by them, and a removed identity, listed again, would return to the row unmatched.
- **An Entra ID person is identified by object ID.** The token's subject is valid only within one app registration and is in no membership list, so a sync could never find the account a sign-in created; a user principal name, which can be reassigned, never links the two.
- **Entra ID uses two groups, not two app roles.** Owner decision. App roles are set up in two places and show nobody until they sign in, while groups are read as Active Directory's are. The cost is two application permissions and one Graph call per sign-in, by group ID, so nesting counts and no group-claim size limit applies; `Directory.Read.All`, `Group.Read.All` or `User.Read.All` would read far more.
- **The service does not read whether an Entra ID account is disabled.** That needs `User.Read.All`; a disabled account cannot sign in at Microsoft and leaves the Users page when removed from its group.
- **A group that does not exist is skipped, and every other group is read.** Owner decision (2026-12-17). Taken for an outage, a deleted or moved group would stop every later group at every sync; taken for an empty group, a moved Hosts group would silently remove every prepared Host with their sites.
- **A site whose two groups together exceed the limit keeps its previous names.** A list cut at the thousandth name would leave people out without warning.
- **A site's name-suggestion groups are deleted with the site, and a site that is added starts without any.** Owner decision (2026-12-27). A group left in the settings would come into force, selected by nobody, for a site added later under the same code.
- **A site's people are stored as people, but a tablet receives only their names.** A name alone cannot receive a message or be told apart from another with the same name.
- **The person visited has no role.** A third role would mean an account, a sign-in and a page for someone who wants to know one thing: that their guest has arrived.
- **Turning on the second factor requires the password.** With a code alone, anyone at a session left open could enroll their own phone and lock the owner out.
- **A new Active Directory, SMTP or SMB server requires the password again.** Owner decision (2026-12-21). The pages never show a stored password, but anyone at a session left open could otherwise have it sent to a server of their own. A changed port, encryption or CA certificate keeps it, because misusing one also takes control of the server or of the network to it.
- **The Account page allows five checks of the password or a code in ten minutes.** Owner decision (2026-12-16): 5. The sign-in page's 20 per address would give someone at an open session four times the guesses a user name gets.
- **A directory user has one count of failed attempts.** An Active Directory account accepts its short name and its name with the domain, so a count by typed name alone gives it twice the attempts.
- **An Entra ID sign-in whose code is redeemed counts against the limit per source address.** The service cannot tell its own callback from a made-up one, and Microsoft throttles the registration that also sends notifications.
- **The staff session cookie is `SameSite=Lax`, not Strict.** A Strict cookie is not sent on the redirect back from Microsoft's sign-in; Lax still withholds it from requests another site makes on its own.
- **After Sign out, and after an account was refused, the next sign-in with Microsoft shows Microsoft's choice of accounts.** Owner decision (2026-12-27). Microsoft would otherwise sign the same account in again without a question, and a person whose other account has the role could not select it. Ending the session with Microsoft too would sign the user out of every other application, and a choice at every sign-in would be one more step for the many who have one account.
- **An Administrator's own row on the Users page works like any other, except for its role and its Disable button.** A sole Administrator who lost the phone can reset their own second factor without root. The role is locked by owner decision (2026-12-16): a role is saved on selection, so one click would end the Administrator's own access.
- **A directory failure is reported by kind, never by the error's text.** An error's text can contain "password" or "certificate" for other reasons.

### Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| The first account, `admin`, waits for a setup code, which root issues on request. Owner decision (2026-12-27). | Nobody can sign in to a new installation until someone with root has run `visitor system setup`. Rejected: a first password that everyone knows, with which whoever reaches the page first takes the kiosk; a code printed during provisioning, which expires unseen and stays in that script's output. |
| A second factor is offered, and required only where an Administrator turns on the switch. | An account without one is protected by its password alone, limited to five attempts in ten minutes. |
| The sign-in rate limit counts user names as well as source addresses. | Anyone who reaches the sign-in page can keep a user name locked out; the count is in memory, another sign-in source still works, and root can restore access. |
| Each rate limit counts at most 1,024 keys at one time. | A flood from over 1,024 source addresses within ten minutes keeps every other address from entering an enrollment code or a password until ten minutes after it; enrolled tablets and sessions keep working. Unbounded, it takes memory until the service stops. The per-name sign-in limit holds 40,960 names, because with 1,024, 52 addresses trying 20 names each would lock out every name not yet counted. |
| Plain LDAP can be selected. | Names and passwords then cross the network unencrypted. LDAPS is the default, the page warns while plain LDAP is selected, and LDAPS never skips the certificate check. |
| A Host's sites are assigned in the app, one person at a time. | A Host is managed in two places: the sign-in source gives the role, the app gives the sites. |
| User accounts are stored in the database. | Every backup destination receives password hashes and second-factor keys; in return a restore brings back the users. |

### What the lab cannot show

- **Active Directory itself.** Only a domain controller shows the matching rule for nested membership (`1.2.840.113556.1.4.1941`), the bitwise test on `userAccountControl`, the limit of 1,000 entries per search, the `noSuchObject` answer for a distinguished name that names nothing, and validation of its certificate against the pasted authority certificate.
