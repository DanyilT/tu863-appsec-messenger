# SEC-01 Strong authentication: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27.

**The story:** a stolen or guessed password alone must not open someone's chats. So the app needs a second factor (one-time codes from a phone), passwords stored so that a leaked database doesn't give them away, and limits that stop an attacker from guessing.

**The verdict on v1: Failed.** Two-factor sign-in, password storage, the account lock and the password policy all work. But the limit on guessing from one IP address can be switched off by any client (F-02), registration tells anyone which usernames and emails exist (F-03), and every new Docker container starts with an admin account whose password is published (F-04). On v2 these are fixed or reduced: [Verdict](#verdict).

## How we tested it

We tested from the outside, the way an attacker sees the app. An automated script, [`scripts/sec01.mjs`](scripts/sec01.mjs), signs in, sends wrong passwords and wrong codes, and reads the answers over HTTP from http://localhost:3001 (and the HTTPS proxy for one check). Three things keep it independent of the app's own code:
- **The one-time codes come from `oathtool`**, a separate TOTP tool. When the app accepts them, it follows the standard (RFC 6238); it isn't only agreeing with itself.
- **Database reads** show what is really stored: hashes and encrypted secrets, not what the app says it stores.
- **Database writes** only set tests up (clearing the throttle rows between tests, giving bob an old bcrypt hash). They are marked `HARNESS` in the logs.

The main attacks were also done by hand in Burp Suite: M-1, M-2 and M-5 in [RESULTS-MANUAL](RESULTS-MANUAL.md). The full log is [EV-01 main](../evidence/EV-01-sec01-main.txt).

## Two-factor sign-in (criteria 1 to 3)

### T-01.1 Turning two-factor on: Pass
- **Risk:** someone who has taken over a signed-in session turns two-factor on with their own phone and locks the owner out. Or the recovery codes can be read again later.
- **Test:** turning it on needed the password, and a wrong confirming code was refused. The 10 recovery codes were shown once and never appeared again in `/api/me`. The database held only 64-character HMAC hashes of the codes and an encrypted TOTP secret.
- **Meaning:** only someone who knows the password can turn two-factor on. A copy of the database alone gives away neither the recovery codes nor the secret behind the one-time codes.

### T-01.2 Turning two-factor off: Pass
- **Risk:** someone at an unlocked, signed-in computer switches two-factor off.
- **Test:** turning it off was refused with a wrong password, with a wrong code and with a code already used. Two-factor stayed on.
- **Meaning:** switching it off needs both the password and a fresh code.

### T-01.3 A half-finished sign-in opens nothing: Pass
- **Risk:** after the password step, the session already counts as signed in, so a stolen password alone is enough.
- **Test:** with a session past the password step but not the code, every request was refused with 401: `/api/me`, the chats, the session list, creating a chat, changing the profile, user search and the main page.
- **Meaning:** the password alone opens nothing, and the code step can't be skipped.

### T-01.4 A code works only once: Pass
- **Risk:** a code seen over someone's shoulder, or caught on the way, is used again within its 30 seconds.
- **Test:** refused: the code that turned two-factor on, a sign-in code sent a second time, and the code of the previous 30-second step. The code of the next step is accepted.
- **Meaning:** each code works once. Accepting the next step's code allows for a phone clock that runs a little fast; `SECURITY.md` documents it.

### T-01.5 A half-finished sign-in expires: Pass
- **Risk:** someone types the password and walks away. Later, another person at the same browser finishes the sign-in with a code.
- **Test:** after the password step, a valid code sent 5 min 15 s later got 401 "Sign in again". A new sign-in with a code straight away got 200. It was run twice; the clean run had no server restart during the wait ([pending-clean](../evidence/EV-01-sec01-pending-clean.txt), [pending](../evidence/EV-01-sec01-pending.txt)).
- **Meaning:** a half-finished sign-in can't be completed after 5 minutes.

### T-01.6 Recovery codes: Pass with a note
- **Risk:** a recovery code works more than once, or the stored codes can be turned back into working ones.
- **Test:** a code worked once, the second use was refused, and its row was marked used. The codes are stored as HMAC-SHA256 with a server key, not with a slow hash like the passwords.
- **Meaning:** recovery codes are single-use, like the one-time codes. The criterion asks for hashes, and a keyed HMAC is one. The codes are random (`xxxx-xxxx-xxxx-xxxx`), not chosen by people, so they can't be guessed from a word list; a slow hash matters far less for them than for passwords.

### T-01.14 Guessing the code: Pass
- **Risk:** someone who already has the password tries every six-digit code.
- **Test:** after 5 wrong codes the account locked. While it was locked, a valid code and the password step were both refused.
- **Meaning:** the second factor can't be brute-forced, so a stolen password is still not enough.

## Password storage (criterion 4)

### T-01.7 How passwords are hashed: Pass
- **Risk:** if the database leaks, the passwords are cracked quickly.
- **Test:** the stored hashes are `$argon2id$v=19$m=32768,t=3,p=1`: Argon2id with 32 MiB of memory and 3 passes. The OWASP minimum is 19 MiB and 2 passes.
- **Meaning:** every guess against a leaked hash costs 32 MiB of memory, which makes cracking on graphics cards slow and expensive.

### T-01.8 Old hashes are upgraded: Pass
- **Risk:** accounts with an older, weaker hash stay weak.
- **Test:** bob was given a bcrypt hash (`$2b$10$`, a `HARNESS` write). After one sign-in it was `$argon2id$`.
- **Meaning:** older accounts move to the stronger hash the next time they sign in, without a password reset.

## Guessing passwords (criterion 5)

### T-01.9 Account lock: Pass
- **Risk:** an attacker tries thousands of passwords against one account.
- **Test:** after 5 wrong passwords the account locked, and even the right password was refused while it was locked. The lock lasted 60 s, then 120 s, then 240 s. After a server restart the lock was still there (`Retry-After 112`) ([lock2](../evidence/EV-01-sec01-lock2.txt), [restart](../evidence/EV-01-sec01-restart.txt)).
- **Meaning:** one account gets 5 guesses before a lock that grows longer each time. Restarting the server doesn't reset it, because the count is kept in the database.

### T-01.10 Real and unknown usernames look the same: Pass with a note
- **Risk:** the sign-in page tells an attacker which usernames exist, so they can build a list of real targets.
- **Test:** a real username (`erin`) and an unknown one got the same status codes and messages, also when locked. The median answer times were 69.3 ms and 70.4 ms over 20 requests each.
- **Meaning:** the sign-in page doesn't reveal which accounts exist, not even through timing. The note: a lock set through a username also covers that account's email, so someone who already has both can confirm they belong together. Also checked by hand in M-1.

### T-01.11 Lock per IP address: **Fail** (F-02)
- **Risk:** password spraying. An attacker tries a few common passwords on many accounts, staying under each account's lock. The per-IP limit is meant to stop this.
- **Test:** the IP lock does start at attempt 21 (the limit is 20). But the app trusts the `X-Forwarded-For` header, and the shipped `docker-compose.yml` exposes the app directly, so the client writes that header itself. 40 tries, each with a new made-up address, never got a 429, and the Devices list showed the made-up IP (203.0.113.66). Behind the Caddy proxy the header is replaced, and the lock works. The per-account lock still held.
- **Meaning:** as shipped, any client can switch the per-IP limit off, so password spraying is not slowed down at all. An attacker can also put a fake IP address in the victim's Devices list. Confirmed by hand in M-5 with Burp Intruder.

### T-01.12 Registration reveals accounts: **Finding** (F-03)
- **Risk:** the sign-in page hides which accounts exist, but another page tells.
- **Test:** registration answered "That username is taken" and "That email is already registered", with no rate limit.
- **Meaning:** anyone can run a list of names or emails through the registration form and learn which ones have accounts, which gets around the careful sign-in page (T-01.10). Confirmed by hand in M-2, which also found no limit at all on creating accounts (F-16).

## Password policy (criterion 6)

### T-01.13 Weak passwords: Pass
- **Risk:** people choose the passwords attackers try first.
- **Test:** refused: 11 characters, `password1234`, `P@ssw0rd2024!`, a password containing the username, `passwordpassword`, `123456789012`, `qwertyuiop123` and `iloveyou1234`. A random password of 12 or more characters was accepted. The code has no outgoing HTTP client, so passwords are never sent to an outside service ([static](../evidence/EV-01-static.txt)).
- **Meaning:** the most common weak passwords can't be used, and the check stays on the server.

## Findings

Details are in [FINDINGS.md](FINDINGS.md).
- **F-02:** `X-Forwarded-For` is trusted with no proxy in front, so the per-IP lock can be bypassed (T-01.11, M-5).
- **F-03:** registration reveals existing usernames and emails (T-01.12, M-2).
- **F-04:** the Docker image creates an `admin` account with the published password `Messenger-Demo-2026` in every new container (static check).
- **F-16:** registration has no limit, so one client can create any number of accounts (M-2).

## Verdict

**SEC-01 on v1: Failed** (criterion 5 and the story goal).
- Criteria 1 to 4 and 6 hold: two-factor sign-in, recovery codes, the two-step sign-in, password hashing and the password policy.
- Criterion 5 asks for failed sign-ins to be counted per account **and per IP**. Any client can choose its own IP (F-02), which defeats the per-IP part.
- Criterion 5 also asks for the same answer whether or not a username exists. Sign-in does this, but registration gives the answer away (F-03).
- F-04 is outside the six criteria, but it defeats the story's goal: in any new container, `admin` signs in with a password printed in the README.

**On v2** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) the story is verified ([RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md)):
- F-02 is fixed ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)): proxy headers are trusted only when a proxy is configured, and 40 forged headers now get 20 × 429.
- F-04 is fixed ([`820620f`](https://github.com/DanyilT/tu863-appsec-messenger/commit/820620f29878a4ebfa879def0427eb1f124112a2)): demo accounts are created only with `SEED_DEMO=1`.
- F-16 is fixed and F-03 reduced ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4)): 5 registrations per IP per hour. A taken name is still reported; hiding that needs email verification.

## Manual checks

Done by hand, in [RESULTS-MANUAL](RESULTS-MANUAL.md):
- **M-1:** sign-in gives the same answer for real and unknown usernames (T-01.10). Pass.
- **M-2:** registration accepts any free name, has no limit and reports taken names and emails (T-01.12, F-03, F-16). Fail.
- **M-5:** 60 failed sign-ins in Burp Intruder. With a new `X-Forwarded-For` each time, nothing was locked (T-01.11, F-02). Fail.
- **M-8:** with JavaScript off, the sign-in form puts the password in the URL (F-15). Fail.

Re-checked by hand on 6 Dec ([RECHECK-BY-HAND](RECHECK-BY-HAND.md#results)):
- **T-01.3:** with the session from the password step, `GET /api/me`, `GET /api/chats` and `POST /api/chats` all got 401. Same as the automated run.

Still to do by hand:
- **T-01.1 in the UI:** scan the QR code with a phone authenticator app, confirm, and check that the recovery codes are shown once (screenshot).
