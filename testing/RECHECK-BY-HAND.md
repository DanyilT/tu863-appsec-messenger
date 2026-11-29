# Re-check by hand: 6 script and browser results

Most of the 53 planned tests were run by automated scripts (S) and browser automation (B). These 6 are the most important S and B results, repeated by hand in Burp Suite Community so the report can say which automated results were confirmed manually. M-1 to M-9 were done by hand from the start, so they are not here.

**Set-up:**
- **Target:** v1, http://localhost:3001 (`PORT=3001 node src/server.js` in a checkout of [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1) at [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)). The verdicts in the report are about v1.
- **Browsers:** Burp's Chromium (Proxy, Open browser) and Safari, as in [README.md](README.md).
- **Accounts:** the seeded ones use the password `Messenger-Demo-2026`. Real IDs on the v1 database: `admin` 1, `mod` 2, `alice` 3, `bob` 4, `carol` 5. Chat 1 is the direct chat between alice and bob.
- **Burp:** Community only (Proxy, Repeater). In Repeater, set the target to `localhost`, port `3001`, no HTTPS.
- **Evidence:** save screenshots as JPEG in [`evidence/screenshots/`](../evidence/screenshots), named `EV-RC.N…`, with N the number of the check below.
- **v2** (http://localhost:3005) should give the same results. One difference in the Repeater steps: before sign-in, v2's `GET /api/auth/csrf` sets a `csrf` cookie instead of `sid` (the F-05 fix), so send `Cookie: csrf=…` with the register and login requests there.

## 1. T-01.3: a pending-MFA session reaches no API (S)

1. In Burp's Chromium, open http://localhost:3001/register and create `recheck_mfa`:
   - email `recheck_mfa@example.test`;
   - password `Quartz-Lantern-4471`.
2. Open Profile, then Enable two-factor authentication. Enter the password, then scan the QR code with a phone authenticator app, or copy the key under "Cannot scan?" and run `oathtool --totp -b <key>`. Confirm one code and close the recovery codes.
3. Sign out. Sign in again as `recheck_mfa` with the password only. **Stop at the code prompt.**
4. In Proxy, HTTP history, select `POST /api/auth/login`. The response should be `{"mfa_required":true,"csrf_token":"…"}`. From it, copy:
   - the `sid` value in `Set-Cookie` (everything up to the first `;`);
   - the `csrf_token` value.
5. Send these in Repeater, with the copied values pasted in:
   ```http
   GET /api/me HTTP/1.1
   Host: localhost:3001
   Accept: application/json
   Cookie: sid=PASTE_SID

   ```
   ```http
   GET /api/chats HTTP/1.1
   Host: localhost:3001
   Accept: application/json
   Cookie: sid=PASTE_SID

   ```
   ```http
   POST /api/chats HTTP/1.1
   Host: localhost:3001
   Accept: application/json
   Content-Type: application/json
   Cookie: sid=PASTE_SID
   X-CSRF-Token: PASTE_CSRF_TOKEN

   {"type":"direct","userId":4}
   ```
6. **Expected:** all three return `401 {"error":"Not authenticated"}`.
7. **Control:** enter a current code in the browser. It signs in. The same `GET /api/me` with the new cookie (from `POST /api/auth/mfa`) returns 200.
8. Screenshot one 401 in Repeater: `EV-RC.1-pending-mfa-401.jpg`.

## 2. T-03.6: mass assignment of `"role":"admin"` (S)

1. In Burp's Chromium, sign in as `alice`. Open Profile and click Save profile once.
2. In HTTP history, send `PATCH /api/me` to Repeater. Keep its `Cookie` and `X-CSRF-Token` headers, and replace the body with each of these in turn:
   ```json
   {"display_name":"Alice Johnson","role":"admin"}
   ```
   ```json
   {"suspended_until":0}
   ```
   ```json
   {"mfa_enabled":0}
   ```
   ```json
   {"id":1}
   ```
   ```json
   {"__proto__":{"role":"admin"}}
   ```
3. **Expected:** each returns `400 {"error":"Unexpected field: role"}` (or the name of the field sent).
4. Change the method to `GET`, path `/api/me`, and remove the body. **Expected:** `"role":"user"` is unchanged.
5. **Registration** has no allow-list, so check that extra fields are ignored:
   1. In Repeater, with no `Cookie` header:
      ```http
      GET /api/auth/csrf HTTP/1.1
      Host: localhost:3001
      Accept: application/json

      ```
   2. Copy the `sid` from `Set-Cookie` and the `csrf_token` from the body, then send:
      ```http
      POST /api/auth/register HTTP/1.1
      Host: localhost:3001
      Accept: application/json
      Content-Type: application/json
      Cookie: sid=PASTE_SID
      X-CSRF-Token: PASTE_CSRF_TOKEN

      {"username":"recheck_ma","email":"recheck_ma@example.test","password":"Quartz-Lantern-4471","display_name":"recheck_ma","role":"admin","mfa_enabled":1,"suspended_until":0,"id":1}
      ```
   3. **Expected:** `201`, with `"role":"user"` and a new id (not 1) in the response.
6. Screenshot the first 400: `EV-RC.2-role-admin-400.jpg`.

## 3. T-05.2: an XSS payload in the display name (B)

1. In Burp's Chromium, as `alice`, open Profile and set the display name to:
   ```
   <img src=x onerror=alert(1)>
   ```
   Click Save profile.
2. In Safari, sign in as `bob` and open chat 1 (alice). Open alice's profile at http://localhost:3001/u/alice too.
3. **Expected:** the name shows as the literal text `<img src=x onerror=alert(1)>`, and no alert box appears, in:
   - the chat list;
   - the chat header;
   - the message sender;
   - the profile page and its tab title.
4. Optional: in Burp's Chromium, press F12, open Console and reload http://localhost:3001 as alice. Expected: no "Content-Security-Policy" errors. The payload is escaped before the CSP would ever need to block it.
5. Screenshot Safari: `EV-RC.3-xss-display-name-text.jpg`.
6. Put the name back: `Alice Johnson`.

## 4. T-04.1: private keys cannot be exported (B)

1. In Burp's Chromium, register `recheck_e2e` (email `recheck_e2e@example.test`, password `Quartz-Lantern-4471`).
2. Open Profile, then Create keys. Tick "Skip the backup", enter the account password, and click Create keys.
3. Press F12, open Console, and paste:
   ```js
   const d = await new Promise((r) => { const q = indexedDB.open('messenger-e2e'); q.onsuccess = () => r(q.result); });
   const recs = await new Promise((r) => { const q = d.transaction('keys').objectStore('keys').getAll(); q.onsuccess = () => r(q.result); });
   const k = recs[recs.length - 1];
   console.log('RSA', k.encPriv.extractable, k.encPriv.usages, 'ECDSA', k.signPriv.extractable, k.signPriv.usages);
   for (const [name, key] of [['RSA', k.encPriv], ['ECDSA', k.signPriv]])
     for (const f of ['jwk', 'pkcs8'])
       try { await crypto.subtle.exportKey(f, key); console.log(name, f, 'EXPORTED'); }
       catch (e) { console.log(name, f, e.name, e.message); }
   ```
4. **Expected:**
   - `RSA false ['decrypt'] ECDSA false ['sign']`;
   - four lines `InvalidAccessError … key is not extractable`;
   - never `EXPORTED`.
5. Screenshot the console: `EV-RC.4-exportkey-refused.jpg`.

## 5. T-02.5: revoking a device (S)

1. In Burp's Chromium, sign in as `alice`. This is device A.
2. **Device B is Repeater:**
   1. Send, with no `Cookie` header:
      ```http
      GET /api/auth/csrf HTTP/1.1
      Host: localhost:3001
      Accept: application/json

      ```
   2. Copy the `sid` and `csrf_token`, then send:
      ```http
      POST /api/auth/login HTTP/1.1
      Host: localhost:3001
      Accept: application/json
      Content-Type: application/json
      User-Agent: Recheck-Device-B
      Cookie: sid=PASTE_SID
      X-CSRF-Token: PASTE_CSRF_TOKEN

      {"username":"alice","password":"Messenger-Demo-2026"}
      ```
   3. Expected: 200. The response sets a **new** `sid` (the ID rotates on login), so copy that one as `B_SID`.
   4. Send `GET /api/me` with `Cookie: sid=B_SID`. Expected: 200.
3. **Device A:** open Profile, Devices. The list shows `Recheck-Device-B` with its created time, last seen time and IP. Click its Revoke button.
4. **Device B:** send `GET /api/me` with `B_SID` again. **Expected:** `401 {"error":"Not authenticated"}`.
5. **Another user can't revoke alice's session:**
   1. Sign in device B again (step 2) and note the new `B_SID`.
   2. On device A, reload Profile. In HTTP history, open the response of `GET /api/me/sessions` (the Devices list loads it) and copy the `id` of the row with `"user_agent":"Recheck-Device-B"`. It is a 24-character hash, not the cookie.
   3. Log bob in from Repeater the same way as step 2 (`GET /api/auth/csrf`, then `POST /api/auth/login` with `{"username":"bob","password":"Messenger-Demo-2026"}`), and copy bob's new `sid` and `csrf_token` from the login response.
   4. Send:
      ```http
      DELETE /api/me/sessions/PASTE_ALICE_SESSION_ID HTTP/1.1
      Host: localhost:3001
      Accept: application/json
      Cookie: sid=PASTE_BOB_SID
      X-CSRF-Token: PASTE_BOB_CSRF_TOKEN

      ```
   5. **Expected:** `404 {"error":"Session not found (use sign out for this device)"}`, and alice's device B still gets 200 on `GET /api/me`.
6. Screenshots: the Devices list and the 401, `EV-RC.5a-devices-list.jpg` and `EV-RC.5b-revoked-401.jpg`.

## 6. T-05.4: an HTML file renamed `.png` (S)

1. In Burp's Chromium, as `alice`, open chat 1 and send any message. In HTTP history, note the `Cookie` and `X-CSRF-Token` of that `POST /api/chats/1/messages`.
2. Send in Repeater, with the two values pasted in. Keep the blank lines and the closing boundary exactly as shown:
   ```http
   POST /api/chats/1/uploads HTTP/1.1
   Host: localhost:3001
   Accept: application/json
   Cookie: sid=PASTE_SID
   X-CSRF-Token: PASTE_CSRF_TOKEN
   Content-Type: multipart/form-data; boundary=----recheck

   ------recheck
   Content-Disposition: form-data; name="files"; filename="x.png"
   Content-Type: image/png

   <!doctype html><html><body><script>alert(document.cookie)</script></body></html>
   ------recheck--
   ```
3. **Expected:** `415 {"error":"This file type is not allowed (images, PDF, ZIP, plain text, audio and video are accepted)"}`.
4. **Control:** in the browser, attach a real PNG to chat 1. Expected: it uploads (201 in HTTP history).
5. Optional: change the part to `filename="x.svg"` and `Content-Type: image/svg+xml`, with the body `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`. Expected: 415 again.
6. Screenshot the 415: `EV-RC.6-html-as-png-415.jpg`.

## Results

Done by hand on 6 December 2026, on v1 at http://localhost:3001 (a checkout of [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)), with Burp Suite Community Repeater and Chrome. The database rows were read afterwards to confirm what was stored.

| # | Test | Same result as the automated run? | What we saw | Evidence |
|---|---|---|---|---|
| 1 | T-01.3 pending MFA | Yes | The sign-in stopped at the code step (200, `"mfa_required":true`). A first try sent the session in a `Set-Cookie:` request header, which the server ignores, so it was redone with `Cookie: sid=…` straight after the password step: `GET /api/me`, `GET /api/chats` and `POST /api/chats` (with the `csrf_token`) all got 401 "Not authenticated". The redo has no screenshot | — |
| 2 | T-03.6 mass assignment | Yes | Control: `PATCH /api/me` with ordinary fields, 200. `suspended_until`, `mfa_enabled`, `id` and `__proto__` each got 400 "Unexpected field". `GET /api/me` afterwards: still `"role":"user"`. Registration with `role`, `mfa_enabled`, `suspended_until` and `id` got 201 with a new id (51); the stored row is `user`, MFA off, not suspended. The request with `"role":"admin"` has no screenshot | [2a](../evidence/screenshots/EV-RC.2a-patch-control-200.jpg), [2b](../evidence/screenshots/EV-RC.2b-suspended-until-400.jpg), [2c](../evidence/screenshots/EV-RC.2c-mfa-enabled-400.jpg), [2d](../evidence/screenshots/EV-RC.2d-id-400.jpg), [2e](../evidence/screenshots/EV-RC.2e-proto-400.jpg), [2f](../evidence/screenshots/EV-RC.2f-role-still-user-200.jpg), [2g](../evidence/screenshots/EV-RC.2g-register-extra-fields-201.jpg) |
| 3 | T-05.2 XSS in the display name | Yes | As bob in Chrome, alice's profile page and its tab title show `<img src=x onerror=alert(1)>` as text, and no alert ran. The chat list, chat header and message sender were not captured | [EV-RC.3](../evidence/screenshots/EV-RC.3-xss-display-name-text.jpg) |
| 4 | T-04.1 `exportKey` | Yes | `RSA false ['decrypt'] ECDSA false ['sign']`, then four `InvalidAccessError … key is not extractable`, and never `EXPORTED` | [EV-RC.4](../evidence/screenshots/EV-RC.4-exportkey-refused.jpg) |
| 5 | T-02.5 revoke a device | Yes | Device B (`Recheck-Device-B`, signed in from Repeater) got 200 on `GET /api/me`. Device A revoked it from the Devices list (`DELETE /api/me/sessions/…`, 200), and device B then got 401. The list shows each session's created and last-seen time, IP, user agent and which one is current. Cross-user: with bob's cookie and token, a `DELETE` of a real session of alice's got 404 "Session not found", and alice's device B still got 200. A first try with the literal `PASTE_ALICE_SESSION_ID` was redone; the redo has no screenshot | [5a](../evidence/screenshots/EV-RC.5a-devices-list.jpg), [5b](../evidence/screenshots/EV-RC.5b-device-b-200.jpg), [5c](../evidence/screenshots/EV-RC.5c-revoked-401.jpg) |
| 6 | T-05.4 HTML named `.png` | Yes | HTML named `x.png` and SVG named `x.svg` both got 415 "This file type is not allowed …". The control upload of a real PNG was not captured | [6a](../evidence/screenshots/EV-RC.6a-html-as-png-415.jpg), [6b](../evidence/screenshots/EV-RC.6b-svg-415.jpg) |
