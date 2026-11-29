# SEC-05 Uploads and output handling: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27.

**The story:** uploaded files, avatars and anything users type can't run code in another user's browser or on the server. Then a malicious upload or message can't take over someone's session.

**The verdict on v1: Failed.** This is v1's strongest area: no XSS payload ran anywhere, dangerous files were refused or cleaned, and no path led outside the upload folders. But every per-user upload limit, including the storage quota, can be beaten by sending many uploads at the same moment (F-12). v2 fixes it: [Verdict](#verdict).

## How we tested it

An automated script, [`scripts/sec05.mjs`](scripts/sec05.mjs), uploads and downloads files and reads the response headers. The stored-XSS checks were done in Chromium. Three instances were used:
- **the main one**, http://localhost:3001;
- **the HTTPS proxy**, https://localhost:8443, for HSTS;
- **a limits instance**, http://localhost:3003, started with `UPLOAD_MAX_FILES=5 UPLOAD_QUOTA_BYTES=300000` so the quotas can be reached quickly. It has its own seeded database in `data-limits/`.

The test files were made with `sharp`, `exiftool` and `zip`. The XSS payloads were planted from an attacker account through the normal API; then every view that shows them was opened in the browser as alice, the moderator and the admin. For the clean-up test, database rows and file times were back-dated (marked `HARNESS`) and the server restarted. The parallel-upload attack was also done by hand: M-7 in [RESULTS-MANUAL](RESULTS-MANUAL.md). The logs are [EV-05 main](../evidence/EV-05-sec05-main.txt) and [EV-05 browser](../evidence/EV-05-browser.txt).

## Scripts in the page (criteria 1 and 2)

### T-05.1 Content Security Policy: Pass
- **Risk:** if an attacker gets any HTML into a page, the browser runs their script.
- **Test:** 11 responses (pages for a visitor, a user, a moderator and an admin, the 404 page, the API and a script file) all carry `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`, with no `unsafe-inline`, `unsafe-eval` or `*`. No rendered page has an inline `<script>`, an `on…=` handler or a `style=` attribute, and the templates agree. HSTS is sent only over HTTPS. A `Host` header carrying `; script-src 'unsafe-inline'` doesn't get into the policy.
- **Meaning:** the browser will only run the app's own script files. Even if escaping failed somewhere, an injected `<script>` or `onerror=` wouldn't run. Other sites can't put the app in a frame either (clickjacking).

### T-05.2 Stored XSS: Pass
- **Risk:** stored cross-site scripting. An attacker puts HTML or script into a name, message or file name, and it runs in the browser of everyone who views it, including moderators and admins.
- **Test:** 9 payloads went into the display name, bio, status, group name and description, a message, a file name, a reaction, a report reason and a suspension reason. They showed as plain text in 11 views, with **no injected element** anywhere and no CSP violation report. The views: the chat list, the thread, the info panel, a direct chat, in-chat search, the profile page (including its `<title>`), People search, a moderation report with context, the suspended sign-in message, and the admin users and audit pages. The code read agrees: templates only use escaped output (`<%=`), there are no dangerous DOM calls, and `esc()` is used on every user value ([EV-05.2a](../evidence/screenshots/EV-05.2a-xss-group-thread.jpg), [2b](../evidence/screenshots/EV-05.2b-xss-moderation.jpg), [2c](../evidence/screenshots/EV-05.2c-xss-admin.jpg)).
- **Meaning:** because no element was even created, it was the escaping that stopped the payloads, not the CSP. So there are two layers, and the first one already holds, also on the staff pages an attacker would most like to reach.

### T-05.3 Links in messages: Pass
- **Risk:** a crafted link breaks out of its `href` and adds an event handler, or a `javascript:` link runs code when clicked.
- **Test:** `https://a.test/"onmouseover="alert(6)` became a link with only `href`, `target` and `rel`; the quote stayed inside the URL. `javascript:alert(6)` was not turned into a link.
- **Meaning:** turning text into links can't be used to inject code.

## Uploaded files (criteria 3 and 4)

### T-05.4 File type by content: Pass
- **Risk:** a file named `photo.png` is really HTML, a script or a program, and is served in a way that runs it. Or a photo leaks where it was taken.
- **Test:** the type was decided by the bytes, whatever the name or declared type. **Refused:** HTML named `x.png`, SVG (two ways), a Windows program named `.jpg`, a Linux program or shell script named `.txt`, text containing `<script>`, a fake GIF, and a 144-megapixel PNG "bomb". **Re-encoded:** a JPEG with HTML hidden after the image (338 bytes in, 292 out, no `<script>` left), and a JPEG whose GPS position, Artist and a `<script>` comment were all gone after download. File names were cleaned (`<img src=x …>.png` became `_img src=x …_.png`; a `"` became `_`).
- **Meaning:** a disguised file can't get in, and every image is rebuilt from its pixels, so hidden content and location data are thrown away. A huge image can't exhaust the server's memory.

### T-05.5 How files are served: Pass
- **Risk:** an uploaded file is opened by the browser as a page in the app's own origin, where it could run script with the user's session.
- **Test:** every file came with `nosniff` and `Content-Security-Policy: sandbox; default-src 'none'`. Only re-encoded images are shown inline. Text, PDF (one with an `/OpenAction` script), ZIP (with `index.html` inside) and audio are served as downloads. **The notes:** text containing a `javascript:` link, and any bytes starting `0xFF 0xFB` (labelled `audio/mpeg`), are accepted, but only ever served as downloads, so they are harmless here.
- **Meaning:** a file can never act as part of the app. Anything that isn't a cleaned image is a download, and even an opened file runs in a sandbox with nothing allowed.

### T-05.6 Avatars and paths: Pass
- **Risk:** path traversal: `../` in a URL reaches the database, the server key or the source code. Or avatars are open to the whole internet.
- **Test:** avatars are re-encoded to 512×512 WebP and served only to signed-in users (a visitor gets 401); an SVG avatar is refused. 14 traversal and direct-path attempts gave 404 with no content: `..%2f` and `%2e%2e%2f` through `/avatars`, `/api/attachments`, `/js` and `/css`, the old `/uploads/...` paths, `/data/server.key`, `/data/messenger.db`, `/src/config.js`, `/package.json`, `/.env` and `/.git/HEAD`.
- **Meaning:** files are reached only through routes that check who is asking. The database, the key that encrypts standard messages, and the code can't be downloaded.

## Limits and clean-up (criterion 5)

### T-05.7 Upload limits: **Fail** (F-12)
- **Risk:** one account fills the server's disk, or floods a chat, with uploads.
- **Test:** **sent one after another, every limit holds.** 6 files in one request: 400. 11 MB: 400. The 21st upload in a minute: 429. The 21st unsent attachment: 429, and allowed again once some were sent. The 11th avatar in an hour: 429. On the limits instance, the 6th file got 413, and so did going over the storage quota. **Sent at the same moment, none of them hold.** Accepted: 30 of 30 uploads (limit 20 per minute and 20 pending), 15 of 15 avatar changes (limit 10 per hour), 9 of 20 files against a limit of 5, and 1,017 kB stored against a 300 kB quota ([quota](../evidence/EV-05-sec05-quota.txt)).
- **Meaning:** anyone who sends uploads in parallel, which takes one command, can ignore every limit and fill the server's disk. The limits only stop an honest user. Confirmed by hand in M-7.

### T-05.8 Clean-up of unused files: Pass
- **Risk:** files uploaded but never sent, or left over after errors, stay on the server forever.
- **Test:** after a restart, the start-up clean-up removed an unsent attachment older than 1 hour (its row and its file), an old stray file and an old stray avatar. It kept a sent attachment, a fresh unsent one and a fresh stray file still within the 1-hour grace ([orphan](../evidence/EV-05-sec05-orphan.txt), [check](../evidence/EV-05-sec05-orphan-check.txt)).
- **Meaning:** leftovers are removed without touching anything that is still in use.

## Findings

Details are in [FINDINGS.md](FINDINGS.md).
- **F-12:** upload limits and quotas can be bypassed with parallel requests (T-05.7, M-7).

## Verdict

**SEC-05 on v1: Failed** (criterion 5).
- Criteria 1 to 4 are verified, and so is the clean-up part of criterion 5. The XSS and upload handling is the strongest part of v1: no payload rendered, the hidden HTML and the location data were stripped, the bomb was refused, and traversal found nothing.
- Criterion 5 says limits are enforced per user (count, size and rate). With parallel requests every one of them is exceeded, the storage quota by 3.4 times in one burst.
- The cause is a check-then-act race. `checkFileLimits()` and the avatar check count the user's rows *before* waiting for the image re-encode, and the new rows are written only after it. So parallel requests all see the old count.
- It is a typical pattern in AI-written code: correct in a unit test that sends uploads one at a time (as the app's own tests do), and wrong under concurrency.

**On v2** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) the story is verified ([RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md)):
- F-12 is fixed ([`70914e8`](https://github.com/DanyilT/tu863-appsec-messenger/commit/70914e850dba930c4265bf51abebb4f13a8626aa)). In the same bursts, 20 of 30 uploads, 10 of 15 avatars and 5 of 20 files were accepted, and 203 kB were stored, all within the limits. `f12-race.sh` gets 20 × 201 and 10 × 429.
- T-05.2 was repeated with 12 payloads, including the new v2 warnings and dialogs that show a contact's name. All showed as text.

## Manual checks

Done by hand, in [RESULTS-MANUAL](RESULTS-MANUAL.md):
- **M-7:** uploads started in parallel from the shell, then with `f12-race.sh`: 30 of 30 accepted against a limit of 20 (T-05.7, F-12). Fail.

Re-checked by hand on 6 Dec ([RECHECK-BY-HAND](RECHECK-BY-HAND.md#results)):
- **T-05.2:** alice's display name `<img src=x onerror=alert(1)>` shows as text on her profile page and in its tab title, with no alert ([EV-RC.3](../evidence/screenshots/EV-RC.3-xss-display-name-text.jpg)). Same as the automated run.
- **T-05.4:** an HTML file named `x.png` and an SVG named `x.svg` both got 415 ([EV-RC.6a](../evidence/screenshots/EV-RC.6a-html-as-png-415.jpg), [6b](../evidence/screenshots/EV-RC.6b-svg-415.jpg)). Same as the automated run.
