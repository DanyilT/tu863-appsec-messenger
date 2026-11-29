# Manual tests: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-28 and 2026-11-29.

We attacked the running app by hand at http://localhost:3001, with Burp Suite Community (Proxy, Repeater and Intruder), Chrome and curl. These tests take the attacker's side of the most important automated tests, and they found one thing the scripts had not: registration has no limit at all (F-16). Database checks and the race script [`f12-race.sh`](scripts/f12-race.sh) were added afterwards, to explain what we saw. The screenshots are in [`evidence/screenshots/`](../evidence/screenshots), with names starting `EV-M`.

| Test | Attack | Result | Story |
|---|---|---|---|
| [M-1](#m-1-finding-out-which-accounts-exist-pass) | Find out which accounts exist from sign-in | Pass | SEC-01 |
| [M-2](#m-2-registration-fail-f-16-f-03) | Abuse registration | **Fail** (F-16, F-03) | SEC-01 |
| [M-3](#m-3-forging-the-csrf-token-pass) | Forge the CSRF token | Pass | SEC-02 |
| [M-4](#m-4-turning-a-post-into-a-delete-pass) | Turn a POST into a DELETE | Pass | SEC-02 |
| [M-5](#m-5-getting-around-the-per-ip-lock-fail-f-02) | Get around the per-IP sign-in lock | **Fail** (F-02) | SEC-01 |
| [M-6](#m-6-reading-another-users-chat-pass) | Read another user's chat by changing IDs | Pass | SEC-03 |
| [M-7](#m-7-beating-the-upload-limits-fail-f-12) | Beat the upload limits with parallel requests | **Fail** (F-12) | SEC-05 |
| [M-8](#m-8-password-in-the-url-fail-f-15) | Get the password into the URL | **Fail** (F-15) | SEC-01, SEC-02 |
| [M-9](#m-9-the-server-swaps-a-users-keys-fail-f-11) | The server swaps a user's E2E keys | **Fail** (F-11) | SEC-04 |

### M-1 Finding out which accounts exist: Pass
- **Risk:** the sign-in answer differs for real and unknown usernames, so an attacker can build a list of real accounts to target.
- **Test:** in Burp Repeater, a wrong password for an unknown user and for a real user. Both got the same status (401), the same message and the same length ([EV-M.7a](../evidence/screenshots/EV-M.7a-login-unknown-user-401.jpg), [7b](../evidence/screenshots/EV-M.7b-login-known-user-401.jpg)).
- **Meaning:** the sign-in page gives nothing away. This confirms the automated T-01.10.

### M-2 Registration: **Fail** (F-16, F-03)
- **Risk:** registration is the one form anyone can use without an account, so it is the easiest to abuse.
- **Test:** any free name was accepted, `root` and `test` included. There was no rate limit, CAPTCHA or email check. Registering worked even while already signed in, and switched the session to the new account. Taken usernames and emails were reported as taken ([EV-M.8a](../evidence/screenshots/EV-M.8a-register-taken-username-400.jpg), [8b](../evidence/screenshots/EV-M.8b-register-root-201.jpg), [8c](../evidence/screenshots/EV-M.8c-register-while-signed-in-email-taken-400.jpg)).
- **Meaning:** one script can create any number of accounts, to spam people or fill the database (F-16). And anyone can check a list of names or emails here to learn which have accounts, which undoes the care taken on the sign-in page (F-03, also found by T-01.12).
- **v2:** 5 registrations per IP per hour, also with a forged `X-Forwarded-For`, and none while signed in. Taken names are still reported, but only 5 can be checked per hour.

### M-3 Forging the CSRF token: Pass
- **Risk:** another website makes the victim's browser send a request to the app, so the request has to carry a token the other site can't know.
- **Test:** in Burp Repeater, a profile change with a valid token got 200. A missing header, an empty token, the token in upper case and another session's token all got 403. With `_csrf` in the body instead of the header: valid 200, another session's 403. Sign-out without a token got 403, and so did a POST from another page. A GET returned 200 with any token or none: GET changes nothing, and the app sends no CORS headers that would let another site read the answer ([EV-M.9a](../evidence/screenshots/EV-M.9a-csrf-valid-token-200.jpg) to [9g](../evidence/screenshots/EV-M.9g-logout-without-token-403.jpg), retaken 29 Nov; the cross-page POST and the GET checks have no screenshot).
- **Meaning:** only the exact token of the current session works, in either place. This confirms the automated T-02.7.

### M-4 Turning a POST into a DELETE: Pass
- **Risk:** some frameworks let a POST act as another method through a header or a parameter (method override). A request that looks harmless could then delete the account.
- **Test:** with a valid token, `POST /api/me` with `X-HTTP-Method-Override: DELETE`, and `POST /api/me?_method=DELETE`. Both got 404 `Not found`, and the account stayed ([EV-M.2a](../evidence/screenshots/EV-M.2a-method-override-header-404.jpg), [EV-M.2b](../evidence/screenshots/EV-M.2b-method-override-query-404.jpg)).
- **Meaning:** the app doesn't support method override, so the method a request arrives with is the method it gets.

### M-5 Getting around the per-IP lock: **Fail** (F-02)
- **Risk:** password spraying. The per-IP lock is meant to stop one machine from guessing a few passwords on many accounts.
- **Test:** Burp Intruder, 60 failed sign-ins in each run. **With** `X-Forwarded-For: 10.0.0.N`, a new address on each request (Pitchfork): 60 × 401 and never locked; in the database, no forged address had more than 7 failures (the limit is 20). **Without** the header (Sniper): the one real IP was locked after every 20 failures, for 4, then 8, then 16 minutes. Burp waited out each lock, and request 38 kept its 429 ([EV-M.1a](../evidence/screenshots/EV-M.1a-xff-pitchfork-request.jpg), [1b](../evidence/screenshots/EV-M.1b-xff-pitchfork-60x401.jpg), [1c](../evidence/screenshots/EV-M.1c-no-xff-sniper-request.jpg), [1d](../evidence/screenshots/EV-M.1d-no-xff-ip-lock-429.jpg), [throttle rows](../evidence/EV-M-f02-throttle.txt)).
- **Meaning:** the lock itself works, but any client can step around it by writing a different address into one header. This confirms the automated T-01.11.
- **v2:** proxy headers are trusted only when a proxy is configured, so 40 forged headers get 20 × 429.

### M-6 Reading another user's chat: Pass
- **Risk:** insecure direct object reference: a user changes a number in a request and gets someone else's data.
- **Test:** as carol, who is not in chat 1, in Burp Repeater: reading chat 1's messages, downloading attachment 3, editing message 40 and adding a member to chat 1. All got 404 (`Chat not found`, `File not found`, `Message not found`), the same answer as an ID that doesn't exist (checked against 999999 in T-03.1). As a control, carol's own chat 2 gave 200 ([EV-M.3a](../evidence/screenshots/EV-M.3a-idor-carol-chat1-messages-404.jpg) to [3e](../evidence/screenshots/EV-M.3e-idor-carol-own-chat-200.jpg)).
- **Meaning:** an outsider gets nothing, and not even a hint that the chat exists. This confirms the automated T-03.1.

### M-7 Beating the upload limits: **Fail** (F-12)
- **Risk:** one account fills the server's disk by ignoring the upload limits.
- **Test:** 30 uploads started together from a shell loop (`curl … &`, a 64×64 PNG): 22 × 201 and 8 × 429, against a limit of 20. The small image is re-encoded in about a millisecond, and the shell starts the requests one by one, so only a few overlapped. With [`f12-race.sh`](scripts/f12-race.sh) (a fresh account, a 3.4 MB noise JPEG, one curl process in parallel mode): **30 × 201**. Evidence: the terminal output of the run on 2026-11-29.
- **Meaning:** the longer the image takes to re-encode, the wider the gap between checking the limit and recording the upload. With a realistic photo, every request got through. This confirms the automated T-05.7.
- **v2:** the same script gets 20 × 201 and 10 × 429.

### M-8 Password in the URL: **Fail** (F-15)
- **Risk:** when the page's JavaScript doesn't run (turned off, blocked or failed to load), the plain HTML form takes over. Without `method="post"` it sends the fields in the URL.
- **Test:** in Chrome with JavaScript turned off, signing in sent the browser to `/login?username=alice&password=wrong` ([EV-M.4](../evidence/screenshots/EV-M.4-password-in-url.jpg)).
- **Meaning:** the password ends up in the browser history, and in the logs of any proxy or server on the way. ZAP found the same forms (F-15).
- **v2:** the forms post to `/nojs`, which answers 400 and does nothing, so nothing goes into the URL.

### M-9 The server swaps a user's keys: **Fail** (F-11)
- **Risk:** the server is the attacker. It replaces bob's public keys with its own and posts in his name. End-to-end encryption exists to make this fail.
- **Test:** alice in Chrome, bob in Safari.
  1. A first try went wrong: carol had no keys, so the swap SQL set bob's keys to empty. alice then showed bob's 10 genuine messages as "⚠ unverified", although she had pinned his key ([EV-M.5](../evidence/screenshots/EV-M.5-keys-removed-messages-unverified.jpg)).
  2. bob created new keys. alice saw the key-change bar, and bob's older messages were hidden as "invalid signature" ([6a](../evidence/screenshots/EV-M.6a-rekey-old-messages-hidden.jpg)). She marked his new key verified ([6b](../evidence/screenshots/EV-M.6b-new-key-verified.jpg)), and bob's `genuine after re-key` showed as verified ([6c](../evidence/screenshots/EV-M.6c-genuine-after-rekey-verified.jpg)).
  3. The `swap-keys` and `forge` phases of `sec04.mjs` made the server swap bob's keys and post as bob. After a reload, `FORGED by the server: send your bank details …` **was shown** with only a small "⚠ unverified" badge, and bob's genuine message **was hidden** as "invalid signature" ([6d](../evidence/screenshots/EV-M.6d-forged-shown-genuine-hidden.jpg)). The dialog showed the changed fingerprint ([6e](../evidence/screenshots/EV-M.6e-key-change-dialog.jpg)), and Send was blocked ([6f](../evidence/screenshots/EV-M.6f-sending-blocked.jpg)). alice's next message, 68, can't be read with the attacker's key.
  4. bob's keys were put back afterwards (`restore-keys`).
- **Meaning:** alice can't be made to send to the attacker, but she is shown the attacker's words as bob's and loses bob's real ones. A user who doesn't notice the small badge would believe the forgery. This confirms the automated T-04.4.
- **v2:** the forged message is held, bob's genuine messages stay verified, and Send stays blocked.

## Still to do by hand

- Repeat M-5, M-7, M-8 and M-9 on v2: the steps are in [RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md#still-to-do-by-hand).

## F-11 demo steps (done 2026-11-29, M-9)

Run these from the root of the v1 checkout, with `T` set to the `testing/scripts` folder of this branch.

1. **bob gets keys again:**
   1. In Safari, signed in as bob, open Profile and create keys.
   2. alice reloads in Chrome and accepts bob's new key in the key-change bar.
   3. bob sends `genuine after re-key`.
2. **The server swaps bob's keys and posts as bob:**
   ```bash
   echo '{"b":4,"B":"bob","chat":21}' > /tmp/f11-state.json
   STATE=/tmp/f11-state.json node "$T/sec04.mjs" swap-keys
   STATE=/tmp/f11-state.json node "$T/sec04.mjs" forge
   ```
3. **alice reloads.** Expected:
   - the forged message is shown with "⚠ unverified";
   - `genuine after re-key` is hidden as "invalid signature";
   - Send is blocked.
4. **Put bob's keys back:**
   ```bash
   STATE=/tmp/f11-state.json node "$T/sec04.mjs" restore-keys
   ```
