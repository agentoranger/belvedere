# The guest and the tablet

## Guest flow

The kiosk page is one HTML document holding all six screens. A typed check-in moves through four of them with no network request between them and sends the whole visit in one request at the end. A check-in should take under 60 seconds, not counting the time spent reading the NDA.

1. **Welcome.** Check in and Check out, under the organization's logo and welcome message. Every screen shows the chosen background.
2. **About you.** Full name, company (optional), email (optional), who you are visiting, purpose of visit, and US person status. The keyboard's Next leads to the next field. The form refuses an email address the server would, so the rejection does not come after the agreement. An expected guest taps I am expected instead of typing.
3. **Agreement.** The current NDA text under its heading, the guest's name and company, and one I agree button, enabled once the end of the text, the space under its last line, has been displayed; until then a line beside the name says to scroll to the end.
4. **Done.** A thank-you that names the host. Returns to Welcome after 10 seconds, or at once when the guest taps the button Done.

Kiosk behavior (**must**):

- **Idle reset.** A screen holding entered data returns to Welcome after 60 seconds without a touch or a scroll; the Agreement screen allows 5 minutes.
- **Double taps.** A screen takes no tap in its first third of a second, so the second half of a double tap does not press what has come under the finger, such as I agree after Continue.
- **Staying current.** The page polls `/healthz`. Idle on Welcome, it reloads when the server's build, appearance or NDA text differs from the page's, and when the page is an hour old. Partway through a check-in, a new NDA text is loaded in place and the guest keeps what they typed; a guest on Agreement is told and reads it to its end again. A new text appears within 30 seconds. A page whose check-in the running release cannot read, as after a rollback, reloads.
- **Suggested names.** Who you are visiting is suggested from a `datalist` in the page, filtered by the browser without script or request: the site's people (members of the directory groups selected for the site, plus its assigned Hosts), by display name only, at most 1,000. The record stores the field's text, selected or typed.
- **I am expected** lists the site's expected guests for today by first name and last initial, with the search box of the check-out list. Where names read alike, each also shows the guest's company. A tap fills in that guest's name, company, host and purpose; the guest then answers the US person question and agrees. If the host already answered it, the tap leads directly to the agreement. The tablet learns only that an answer exists, never the answer. Anyone in the lobby can tap a name and see those four fields.
- **Before the kiosk page.** Until an NDA text is published, `GET /` shows an enrolled tablet a neutral "this kiosk needs attention" page in the installation's theme, which checks again every minute. A device not enrolled gets the enrollment page, which renews the cookie of a browser that still holds a tablet's key ("Kiosk trust").
- **One window.** Every screen fits a landscape tablet's browser-tab viewport of about 1,280 by 620 pixels; only the agreement text, a list of names longer than the window, and the form under a notice scroll.
- **A notice** (a rejected field, a request that failed, a new agreement text) has a row of its own above the screen. It covers nothing, and the on-screen keyboard does not cover it.
- **Wording** is warm and direct, without legal boilerplate outside the NDA itself.

### Check in

The kiosk generates the visit id with `crypto.randomUUID()` and sends the visit as `PUT /api/visits/{id}`. The id is the visit's key, so the request is idempotent: a retry finds the visit stored, receives the same body with status 200 (the first received 201), and changes nothing. The response holds only data the request sent, so another visit's id reveals nothing.

The request carries the SHA-256 of the NDA text the guest was shown. The server rejects any but the current text's, and the kiosk then loads the new text, so no one agrees to a replaced text.

Tapping I agree is the acceptance. The check-in event records the NDA version, the server's time, the site, the kiosk, and a digest of the visit's details, which commits the record to the name and company exactly as the Agreement screen displayed them. The record view states it in one plain sentence.

### Check out

Check-out takes two taps and under five seconds.

- The list shows the site's open visits for today, most recent first, by first name and last initial. Where names read alike, each also shows its check-in time. Over 12 visits, a search box filters the list by the first word typed, with or without its accents, so a guest who types a full name finds the entry. It never shows a company, a host or a full last name. Anyone in the lobby can check out any visit open today.
- Tapping a name checks the visit out at once. The Done screen offers Undo for 5 seconds, or until the guest leaves it; the server accepts the undo only from the same kiosk within 15 seconds, as a `check_out_undone` event. The same check-out or undo again within that time, as a browser sends it whose connection broke before the answer, is accepted and changes nothing. The screen cannot be left while the undo is pending, and an undo that the service does not answer is displayed as unconfirmed, with where to look, never as failed.
- A Host or an Administrator can close an open visit from the staff pages, as a `staff_check_out` event; who did it is in the service's log.
- The service closes a visit with an `auto_close` event if it is still open at midnight in its site's time zone, or when its site is removed. Neither close is ever shown as a guest's check-out.

### Expected guests

A Host enters a guest before the visit: site, day, name, company, the person visited, purpose, and, if known, the guest's email address and US person answer. Nothing is sent to the guest.

- An expected guest is not part of the record or the chain; until used, it can be deleted.
- **The person visited** is chosen from the site's people: the form lists at most 20 whose name, user principal name or email address contains the Host field's text, each with that address so that namesakes can be told apart, and after Find host the page says how many it lists. The entry stores the person as they were then; the record stores only the name.
  - A user principal name or an email address typed in full selects its person, too. A name or an address that two of the site's people share is rejected until one is selected, unless one of them has no address and is listed by the name alone. Text that matches none of them is stored as a free-text name, or rejected if it contains an `@`, as that of a person of another site would, because the tablet shows the host as it is stored.
- **At check-in.** The check-in names the expected guest it came from, and the server deletes that row in the transaction that stores the visit. An unused row is deleted after midnight of its day in its site's time zone.
- If the guest enters at the tablet the same person the entry holds, that transaction also stores the person, and the user who entered the guest, in `visit_person`. This row serves the arrival notification, is not part of the record or its chain, and is deleted after one day.
- **The US person answer and the email address.** A check-in that names an entry and sends no answer, or no email address, takes it from the entry, read in the transaction that stores the visit, and only when the check-in's name matches the entry's name. With no answer available, the server rejects the check-in and the tablet asks the guest. What the guest gives belongs to the visit. No kiosk route returns the entry's address, so the tablet's email field stays empty.
- **The notification.** The person visited is notified at once that a guest is scheduled, through each enabled channel that can reach them (`notifications.md`). The entry records each channel's notification as pending until it is sent.

## Kiosk trust (**must**)

The kiosk is an untrusted device in a public lobby: it can add records and close today's visits, and nothing else.

- An Administrator enrolls a tablet with a one-time code, entered once on the device. Revocation is immediate.
- Enrollment sets a random 260-bit token in a `__Host-` cookie marked `Secure`, `HttpOnly`, `SameSite=Lax`; the server stores only its hash. Every `GET /` from an enrolled kiosk sets the cookie again (Chrome keeps no cookie longer than 400 days).
- **The browser stores its enrollment twice, in the cookie and in a key,** because a browser can lose a cookie alone. An unenrolled device generates a non-exportable Ed25519 key pair with the Web Crypto API and stores it in IndexedDB. The public key is sent with the enrollment code and stored on the kiosk's row in the transaction that redeems the code.
- **A signature restores the cookie.** The unenrolled page carries a challenge: an expiry one minute ahead and an HMAC of it that only the running service can compute. A browser with a key signs it and sends the public key, the signature and the challenge to `POST /enroll/key`:
  - key of an enrolled kiosk: a new token is set, invalidating the previous one, and the kiosk page opens;
  - key of no kiosk: 404, and the browser replaces its key;
  - key of a kiosk whose site is not configured (as after restoring a snapshot from before the site existed): 409 and no cookie;
  - after a 409 or any other failure the browser keeps its key and retries every minute unless someone is typing a code.
- **Revoke invalidates a kiosk's key and token;** a reset invalidates every key; a restore keeps the keys of the tablets it keeps. Clearing a tablet's cookies does not remove its access.
- Kiosk routes are write-only, except the check-out list, today's expected guests and the suggested names. They return no closed visit, no visit of another day or site, and no visit field beyond the four of the check-out list; for an expected guest, the four fields the host entered and whether the US person question was answered, never the answer; for staff, a display name only.

## Decisions

- **The oldest supported tablet is the oldest one that Chrome still updates (Android 10).** A browser that receives no fixes has no place in a lobby; Chrome before 137 cannot sign with the tablet's key and uses the cookie alone.
- **A tablet's enrollment is stored twice, as a cookie and as a key, and either alone is enough.** Owner decision: enrollment survives everything except clearing all browser data. A cookie can be lost without anyone clearing it; a second copy of the token in `localStorage` would be readable by any script that ever ran in the page, while a non-exportable key is usable only while such a script runs, and the one-minute challenge keeps it from collecting signatures.
- **The key is Ed25519, stored in IndexedDB.** Every supported browser can sign with it and the standard library verifies it in one call; IndexedDB is the only storage that keeps a key object without making it exportable.
- **Responses to a challenge are not rate-limited.** The enrollment limit protects a 40-bit code; a response is checked on its HMAC and its signature before the database is queried, and one signed with a key that no kiosk enrolled then costs one read by a unique index, as an unknown cookie does, and finds nothing.
- **A cookie issued through the key carries a new token.** The server stores only the token's hash and cannot issue the old one, and ending the token a lost cookie held is safer.
- **A tablet whose site is not configured keeps its key, and is answered with 409.** A restore can bring back a site's tablets without the site, and after a 404 the browser would replace its key for a state that adding the site ends.
- **The log records whether an unrecognized tablet sent a cookie.** The enrollment page looks the same either way, and one word tells a cookie the server ended from one the browser lost.
- **The tablet's cookie is `SameSite=Lax`, like the staff cookies.** Strict withholds the cookie on arrival from a link, another app or a redirect, leaving the tablet on the enrollment page; the cross-site check covers every state-changing route.
- **The key script loads only on the enrollment page.** On the kiosk page it would be a fifth request; a browser that keeps its cookie but loses its key gets no new key until it is enrolled again.
- **The enrollment page carries the application's branding, and the guest's pages carry the organization's.** Owner decision: the lobby's branding belongs to the Administrator, and an application logo would be one more request on the guest's page.
- **The tablet uses, but never displays, the email address and the US person answer that a Host enters in advance.** A person's status or email address does not belong in a lobby. Requiring the name to match keeps a guest who tapped another's line and typed over it from receiving that person's answer and address.
- **A notice on the tablet has a row of its own above the screen.** Fixed over the bottom of the window it covered the buttons a guest needs next, and the on-screen keyboard covers that part of the window; in a short window the form under it scrolls instead.
- **The end of the agreement is the space under its last line, and a line says why I agree is dimmed.** A guest who could read the last line, and was asked for a few more pixels of scrolling without being told, had no way to go on.
- **Expected guests whose names read alike on the tablet also show their company.** Owner decision (2026-12-27). A guest would otherwise have to guess the line, and a wrong one fills in the details of another. As the company then stands on a public screen, every other name goes without it, just as every other open visit goes without its check-in time, and the server decides which do, so that the tablet never holds more than it shows.
- **A list's search looks for the first word typed.** An entry reads as a first name and an initial, so a guest who typed the full name found nothing.
- **A page's one-hour age limit is counted from when it loaded,** not from the last touch: a lobby never idle for an hour would otherwise keep showing yesterday's names.
- **The last screen has a button, Done, that ends it at once.** Owner decision (2026-12-25). Guests who arrive together would otherwise wait for each other's screens to end. Left alone it still ends after 10 seconds, so that no name stays on the tablet.
- **A screen takes no tap in its first third of a second.** Owner decision (2026-12-26). The second half of a double tap would press the button that has come under the finger: on Continue it would accept, unread, an agreement that fits the screen, and on Check out it would check out another guest. Android counts two taps up to 0.3 seconds apart as one double tap; a longer pause would also ignore the taps of a guest who is quick.

### Trade-offs accepted

| Decision | What was accepted with it |
| --- | --- |
| The check-out list and the expected guests are shown on the tablet. | Anyone in the lobby sees first names and last initials, can check out any visit open today, and can read an expected guest's name, company, host and purpose. A wrong check-out not undone in time stays in the record. |
| The tablet suggests names from a directory group, in a list embedded in the page. | Up to 1,000 staff display names reach the lobby; in return no route, script or request filters them. A list of the site's Hosts alone would expose less. |
| A name, or an agreement's text, that contains a non-printing character is rejected; an agreement exempts only the line feed and the tab. | Text normally written with a zero-width joiner, a soft hyphen or a direction mark does without it; in return no invisible character reaches the record, a printed visit, the export or a published agreement, whose text is hashed. |

### What the lab cannot show

- **A person using the real tablet.** The 60-second check-in target applies to a guest using the production NDA text on the lobby's device.
- **A list of a thousand names on the tablet's own browser,** and a background video on it: its decoding cost, and whether it resumes by itself when the screen comes back.
- **What the tablet's Chrome does with Caddy's empty 502.** While the service restarts, Caddy answers the page request with an error status and no body; the browser tests drive the attention page's retry, not that moment on a tablet.
