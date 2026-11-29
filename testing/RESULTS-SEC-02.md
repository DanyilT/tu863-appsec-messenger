# SEC-02 Session management: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27.

**The story:** sessions expire, can be listed and ended, and every request that changes something must prove it came from the app itself. Then a lost device, a stolen cookie or a malicious website can't act as the user.

**The verdict on v1: Failed, with low impact.** Timeouts, new session IDs, the Devices list, CSRF tokens, the Origin check and the cookie flags all work. One gap breaks criterion 4: a sign-in waiting for its MFA code survives a password change (F-06). Separately, the way the CSRF protection was built lets anyone lock an IP address out of the sign-in page (F-05). Both are fixed in v2: [Verdict](#verdict).

## How we tested it

An automated script, [`scripts/sec02.mjs`](scripts/sec02.mjs) (shared helpers in [`scripts/common.mjs`](scripts/common.mjs)), acts as several clients over HTTP and live Socket.IO connections. It runs against three instances:
- **the main one**, http://localhost:3001;
- **the HTTPS proxy**, https://localhost:8443, for the cookie flags;
- **a short-timeout instance**, http://localhost:3002, with a 60-second idle limit and a 180-second absolute limit instead of 30 minutes and 12 hours, so the timeouts can be tested in minutes.

The live connections use `socket.io-client` with the test client's cookie and a chosen `Origin` header; the results for the polling transport were confirmed with plain `curl`. Database writes only set tests up (removing the anonymous sessions left by the SEC-01 run, alice's earlier test sessions, and the flood sessions after T-02.12). They are marked `HARNESS` in the logs. The CSRF token and method override were also attacked by hand in Burp Suite: M-3 and M-4 in [RESULTS-MANUAL](RESULTS-MANUAL.md). The logs are [EV-02 main](../evidence/EV-02-sec02-main.txt) and [EV-02 short](../evidence/EV-02-sec02-short.txt).

## Timeouts (criterion 1)

### T-02.1 An unused session ends: Pass
- **Risk:** a session left open on a shared or lost device stays usable forever.
- **Test:** on the short-timeout instance, a session silent for 75 s got 401, and its database row was deleted. A control session with a request every 15 s stayed signed in past the 60-second limit.
- **Meaning:** an unused session ends by itself (after 30 minutes in the normal set-up), and an active user is not thrown out.

### T-02.2 Every session has a maximum age: Pass
- **Risk:** a stolen cookie that the attacker keeps using never expires.
- **Test:** a session with a request every 15 s was refused 180 s after sign-in, the absolute limit of this instance.
- **Meaning:** even an active session ends after a fixed time (12 hours in the normal set-up), so a stolen cookie has a limited life.

### T-02.3 Live connections expire too: Pass
- **Risk:** the live connection keeps delivering messages after its session has expired.
- **Test:** a socket on a silent session was dropped after 83 s (60 s idle, plus the 30-second check). A socket sending `typing` every 15 s was dropped at 180 s.
- **Meaning:** the same limits apply to the live message stream, not only to page requests.

## A new session ID at every step (criterion 2)

### T-02.4 Session fixation: Pass
- **Risk:** session fixation. An attacker plants a session cookie they know in the victim's browser, waits for the victim to sign in, and then uses the same cookie.
- **Test:** the session ID changed after sign-in, after the password step and after the MFA step. A planted anonymous cookie got 401 once the victim had signed in. The cookie from the password step stopped working when MFA was completed. A password change gave the current session a new ID, and the old cookie got 401. A role change deleted all of that user's sessions (T-02.6 e).
- **Meaning:** a cookie known before sign-in, or before a change of password or role, is useless afterwards.

## Seeing and ending sessions (criterion 3)

### T-02.5 Devices list: Pass
- **Risk:** someone who lost a phone can't see or end the session left on it.
- **Test:** the Devices list shows when each session was created and last used, its IP address, its browser and which one is the current session. The IDs it shows are hashes, never real session IDs. Revoking session B gave B 401 and dropped its live connection within 1 ms. "Revoke all others" ended 2 sessions and kept the current one. bob couldn't revoke alice's session (404), and the current session can't be revoked from the list.
- **Meaning:** a user can find a lost device's session and end it at once, and the list itself gives away no usable session ID.

### T-02.11 Sign-out: Pass
- **Risk:** after sign-out, the old cookie still works.
- **Test:** the cookie replayed after sign-out got 401, and its row was deleted.
- **Meaning:** signing out ends the session on the server, not only in the browser.

## Ending sessions after a security change (criterion 4)

### T-02.6 Other sessions end: Pass with a note (F-06)
- **Risk:** an attacker who already has a session keeps it after the owner changes the password, or after the account is suspended.
- **Test:** the other session ended (401), and its live connection dropped within 2 to 137 ms, after each of these: a password change, turning MFA on, turning MFA off, a suspension (the suspended user also can't sign in: 403) and a role change. **The note:** a second sign-in that was waiting at the MFA step survived the password change, and then completed with a valid code ([static](../evidence/EV-02-static.txt)).
- **Meaning:** changing the password throws out every other session at once, with one gap: a sign-in that is half done (password typed, code not yet sent) survives. The impact is low, because it still needs a valid code within 5 minutes. But it is exactly what criterion 4 says must not happen, and the app's own code comment promised it.

## Requests from other sites (criterion 5)

### T-02.7 CSRF token: Pass
- **Risk:** cross-site request forgery. A page on another website makes the victim's browser send a request to the app, with the victim's cookie: post a message, change the profile, delete the account.
- **Test:** each of these got 403: no token, an altered token, bob's token with alice's cookie, a cross-site form POST, a DELETE without a token, sign-out without a token, the token from before sign-in used after it, and sign-in without a token. The app sends no CORS headers, so another site can't read the token. Each session gets its own token. alice's bio stayed unchanged.
- **Meaning:** another website can't make changes as the user, because it can't learn the token, and a token from another session or from before sign-in doesn't work. Checked by hand in M-3.

### T-02.10 Origin check on live connections: Pass
- **Risk:** cross-site WebSocket hijacking. A page on another website opens a live connection with the victim's cookie and reads their messages as they arrive.
- **Test:** these were refused with 403 "Origin not allowed": a foreign origin (WebSocket and polling), `null`, the look-alike `http://localhost:3001.evil.test`, and a missing `Origin` with `Sec-Fetch-Site: cross-site`. A connection with no cookie was refused too. A client that sends neither header is accepted, as `SECURITY.md` documents: that is a program, not a browser, so it doesn't carry a victim's cookie.
- **Meaning:** only the app's own pages can open a live connection with the user's cookie.

### T-02.12 The anonymous-session cap: **Finding** (F-05)
- **Risk:** the CSRF protection itself is used to keep people out.
- **Test:** the app stores a session for every visitor who isn't signed in, only to hold their CSRF token, and allows a fixed number per IP address. 200 token requests from one IP filled that number. After that, every visitor from the IP got 429 on `/login` and couldn't sign in (403, no token).
- **Meaning:** one person can lock everyone behind the same IP address, such as an office or a campus network, out of the sign-in page. With F-02 (a forged `X-Forwarded-For`), they can choose which IP to lock out.

## The session cookie (criterion 6)

### T-02.8 Cookie flags: Pass with a note
- **Risk:** the session cookie is sent unencrypted, read by page scripts, sent with requests from other sites, or overwritten by another site on the same domain.
- **Test:** over HTTPS the cookie is `__Host-sid` with `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`, and a 12-hour expiry. Over plain HTTP it is `sid` without `Secure`, as `SECURITY.md` documents.
- **Meaning:** over HTTPS the cookie is as locked down as a browser allows: never sent unencrypted, never readable by scripts (so an XSS bug couldn't steal it), not sent by other sites, and not replaceable from a subdomain. The plain-HTTP version is only for local development; a real deployment must use HTTPS.

### T-02.9 A forged HTTPS header: Info
- **Risk:** a client tells the app it is on HTTPS when it isn't.
- **Test:** with direct access, a client that sent `X-Forwarded-Proto: https` over plain HTTP switched the app into its HTTPS cookie mode and got an HSTS header. Behind the Caddy proxy, the header is replaced.
- **Meaning:** no gain for an attacker was found. It has the same cause as F-02, proxy headers trusted with no proxy in front, and was fixed with it.

## Findings

Details are in [FINDINGS.md](FINDINGS.md).
- **F-05:** the per-IP cap on anonymous sessions locks an IP out of the sign-in page (T-02.12).
- **F-06:** a sign-in waiting at the MFA step survives a password change (T-02.6).

## Verdict

**SEC-02 on v1: Failed** (criterion 4, low impact). Criterion 4 is read strictly.
- **F-06 breaks criterion 4.** "Revokes every other session of that user" is not met while a waiting sign-in survives. The comment at `src/lib/sessions.js:26`, written by the AI that built the app, promised this, but no code did it.
- **The impact is low.** The waiting sign-in still needs a valid second factor within 5 minutes.
- **F-05 doesn't break a criterion.** The CSRF protection works, but the way it was built (a stored session for every anonymous visitor, capped per IP) creates a denial of service on sign-in. The AI introduced this weakness while meeting criterion 5, and anyone can aim it with F-02.
- **The plain-HTTP cookie (T-02.8) is a documented limitation**, not a failure. It applies only outside an HTTPS deployment.
- The other five criteria hold.

**On v2** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) the story is verified ([RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md), [EV-R-02-main](../evidence/v2/EV-R-02-main.txt)):
- F-06 is fixed ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4)): sessions waiting at the MFA step are deleted too, and the waiting sign-in in T-02.6 is refused.
- F-05 is fixed ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)): no session is stored before sign-in. 205 requests from one IP stored nothing, got no 429, and the victim could still sign in.
- T-02.9 is fixed with F-02 (same commit): over plain HTTP the cookie stays `sid`, with no HSTS.

## Manual checks

Done by hand, in [RESULTS-MANUAL](RESULTS-MANUAL.md):
- **M-3:** the CSRF token. A valid token works; a missing, empty, uppercased or other session's token gets 403, in the header and in the body; sign-out without a token gets 403 (T-02.7). Pass.
- **M-4:** method override. A POST can't be turned into a DELETE with `X-HTTP-Method-Override` or `?_method=` (404, the account stays). Pass.
- **M-8:** with JavaScript off, the sign-in form puts the password in the URL (F-15). Fail.

Re-checked by hand on 6 Dec ([RECHECK-BY-HAND](RECHECK-BY-HAND.md#results)):
- **T-02.5:** device B got 200, device A revoked it from the Devices list, and device B then got 401; the list shows created, last seen, IP and user agent ([EV-RC.5a](../evidence/screenshots/EV-RC.5a-devices-list.jpg), [5b](../evidence/screenshots/EV-RC.5b-device-b-200.jpg), [5c](../evidence/screenshots/EV-RC.5c-revoked-401.jpg)). bob's attempt to revoke a session of alice's got 404, and her device B stayed signed in. Same as the automated run.

Still to do by hand:
- **T-02.7 in a real browser:**
  1. Serve a page from `python3 -m http.server 8000` with an auto-submitting form to `http://localhost:3001/api/chats` and a `fetch(..., {credentials: 'include'})`.
  2. Open it in Safari while signed in as bob.
  3. Expected: the browser doesn't send the cookie (`SameSite=Strict`), and the server answers 403 anyway.
  4. Screenshot the Network panel.
- **T-02.8:** the `__Host-sid` cookie in the browser's dev tools at https://localhost:8443 (screenshot).
