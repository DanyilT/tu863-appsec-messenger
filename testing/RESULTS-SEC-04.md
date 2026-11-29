# SEC-04 End-to-end messages and keys: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27.

**The story:** in an end-to-end (E2E) chat, every message is provably from its sender and every contact's key can be verified. Then neither the server nor another member can forge, replay or read messages by swapping keys.

**The verdict on v1: Failed.** The cryptography is sound: private keys can't leave the browser, the server refuses replayed and tampered messages, key changes need the password and are announced, and the key backup is strong. But when the server itself swaps a contact's keys, the browser shows the attacker's message and hides the contact's genuine ones (F-11). That is exactly the attack the story was written to stop. v2 fixes it: [Verdict](#verdict).

## How we tested it

E2E encryption happens mostly in the browser, so it was tested from both sides:
- **The server side:** the `server` phase of [`scripts/sec04.mjs`](scripts/sec04.mjs). A separate Node implementation of the protocol, written for the tests from the format `SECURITY.md` documents, sends correct and broken messages, edits and key changes to http://localhost:3001.
- **The browser side:** the real app in Chromium, signed in as a test user `e4a_…`. The other user, `e4b_…`, is played by the same Node implementation. So the browser receives messages that the app's own code never made, and Node checks what the browser sends. The browser verified and decrypted the Node user's text and image, and Node verified and decrypted the browser's reply, so the two implementations agree.
- **A malicious server** is played by changing database rows and files directly. These changes are marked `HARNESS` in the logs and undone afterwards.
- Code was run in the page's console only to read IndexedDB and to call the app's own backup functions.

The key swap was also done by hand in two browsers: M-9 in [RESULTS-MANUAL](RESULTS-MANUAL.md). The logs are [EV-04 server](../evidence/EV-04-sec04-server.txt) and [EV-04 browser](../evidence/EV-04-browser.txt).

## Keys (criteria 1 and 6)

### T-04.1 Private keys can't be taken out: Pass
- **Risk:** a script on the page (an XSS bug or a bad extension) reads the private keys and sends them away, which would let the attacker read and sign messages forever.
- **Test:** after keys were created in the UI, IndexedDB held an RSA-OAEP private key for decrypting and a separate ECDSA P-256 private key for signing, both `extractable: false`. Exporting them (`exportKey` as JWK or PKCS#8) and wrapping them (`wrapKey`) failed with `InvalidAccessError`. The public halves match what the server publishes.
- **Meaning:** the browser can use the keys but will never hand them out, even to code running on the page. One key decrypts and another signs, so neither job weakens the other.

### T-04.10 Key backup: Pass
- **Risk:** the backup file, which holds the private keys, is cracked with a weak passphrase, or altered so it decrypts with weaker settings.
- **Test:** an 11-character passphrase was refused (in the UI and in the function). The backup is version 2, with PBKDF2-SHA256 at 600,000 iterations, a 16-byte salt and AES-GCM, and no key in clear. These were all refused: the wrong passphrase, fewer iterations, SHA-1, and a changed salt, IV, data or version. More iterations were refused too, because the header is authenticated. Only the passphrase's length is checked, not its strength.
- **Meaning:** guessing the passphrase of a stolen backup is slow, and nobody can edit the file to make it weaker.

## Every message is signed (criterion 2)

### T-04.2 Tampered messages: Pass with a note (F-10)
- **Risk:** the server changes a message's bytes, or puts someone else's name on it.
- **Test:** one flipped bit of ciphertext, or a message moved to another sender, showed "⛔ This message failed verification (invalid signature) and was hidden". **The note:** the message moved to another sender also made the real sender's next genuine message disappear, as "counter went backwards" (F-10).
- **Meaning:** the browser catches any change to a message. But a rejected message still counted towards the order check, so one forged message could hide a genuine one.

### T-04.9 The server holds only ciphertext: Pass
- **Risk:** the "end-to-end" messages are readable on the server after all.
- **Test:** the browser's message verified with its published key and decrypted only in Node, with the recipient's key. No plaintext was found in the messages table, the raw `messenger.db`, its `-wal` and `-shm` files. The stored image is ciphertext (no PNG header).
- **Meaning:** whoever has the server or its database can't read E2E chats.

### T-04.11 Tampered attachments: Pass
- **Risk:** the server swaps or changes an encrypted image on disk.
- **Test:** after one byte of the encrypted image was flipped on disk: "🔒 Could not decrypt image" (the signed hash `91070BBA…` didn't match the served file's `47864EDC…`). The first reload still showed the picture from the browser cache (`Cache-Control: private, max-age=3600`). The attachment is served as `application/octet-stream`, as a download, with a sandbox CSP and `nosniff`.
- **Meaning:** a changed file is refused, not shown, because its hash is part of the signed message.

## Replays and order (criteria 2 and 3)

### T-04.3 Replayed and reordered messages: Pass
- **Risk:** the server, or a member, re-sends an old message, or plays messages out of order, to change what a conversation says.
- **Test:** the server refused all 17 of these: an exact replay (409), a lower counter (409), timestamps 15 minutes off either way (400), no signature, an attacker's key, ciphertext or a wrapped key changed after signing, a message signed for another chat, a missing wrapped key (409), another user's signed message, a wrong `senderId`, a replayed edit, an edit moved to another message, and a message signature used as an edit and the reverse. The 3 valid controls were accepted. In the browser, a correctly signed message injected with an old counter was hidden as "counter went backwards".
- **Meaning:** a signed message works once, in its chat, in its place, from its sender. Both the server and the browser check this.

## Keys and verification (criterion 4)

### T-04.4 A key swapped by the server: Pass for sending; **Finding** for receiving (F-11)
- **Risk:** the server is the attacker. It quietly replaces a contact's public keys with its own, so it can read what users send and sign messages in the contact's name.
- **Test:** the server swapped the Node user's keys without telling anyone. Sending was handled well: a red bar appeared, Send opened a review dialog (old and new fingerprint, new safety number), and closing it gave "Review and accept the new key before sending". Nothing was sent (database checked). **But** the attacker's message, signed with the swapped-in key, **was shown** with only a small "⚠ unverified" badge, and the contact's **genuine** earlier messages **were hidden** as "invalid signature".
- **Meaning:** the user can't be tricked into sending to the attacker, but is shown the attacker's words and loses the real person's. The browser checks each incoming signature against the key the server serves now, not the key it pinned earlier. Confirmed by hand in M-9.

### T-04.5 A new browser: Limitation confirmed
- **Risk:** the same swap, seen in a browser that has no saved (pinned) keys yet.
- **Test:** with the pins cleared (a new browser that imported the backup), no warning appeared at all. The forged message showed with 🔏, like a verified one, and became the chat-list preview. Anything sent would have gone to the attacker's key.
- **Meaning:** a browser trusts the first key it sees for a contact ("trust on first use"), which `SECURITY.md` documents. F-11 makes it worse, because the forgery looks verified.

### T-04.6 Safety numbers: Pass with a note (F-09)
- **Risk:** the two people can't check that nobody is in the middle.
- **Test:** the browser's safety number, `66824 49079 … 64643`, was the same as the one Node calculated independently from the published keys. "Mark verified" showed ✔ VERIFIED, and after the key swap it changed to "⚠ key changed". **The note:** the chat info panel listed every participant as "No keys yet" (F-09).
- **Meaning:** two people comparing the number in person or on a call can confirm their keys. The info panel's wrong text could make them think keys are missing.

## Changing keys (criterion 5)

### T-04.7 Re-authentication: Pass
- **Risk:** someone with a stolen session replaces the user's keys with their own.
- **Test:** `PUT /api/me/key` was refused with no password, a wrong password, and (for a user with MFA) a missing or wrong code; the control with password and code was accepted. 5 failures locked the account (429). Also refused: a 1024-bit RSA key, a P-384 key and a point not on the curve. A private key sent by mistake as the public key was cut down to its public part (no `d` stored).
- **Meaning:** only the account owner, with the password and code, can change the keys, and only to keys of the right type and strength.

### T-04.8 Key changes are logged and announced: Pass
- **Risk:** a key change happens silently, so nobody notices.
- **Test:** a key change wrote a `key_events` row (kind, old and new fingerprint, IP, time), stored a `key_changed` notification for every chat partner, and pushed it live. Publishing the same key again wrote nothing.
- **Meaning:** every partner hears about a key change, and there is a record of it. A change made directly in the database (as in T-04.4) skips this, which is why the browser's own check matters.

## Findings

Details are in [FINDINGS.md](FINDINGS.md).
- **F-09:** the chat info panel shows "No keys yet" for everyone (T-04.6).
- **F-10:** a rejected message still counts in the order check, so it can hide a genuine one (T-04.2).
- **F-11:** under a server key swap, the forged message is shown and the genuine ones are hidden (T-04.4, T-04.5, M-9).

## Verdict

**SEC-04 on v1: Failed** (criterion 2 together with the story goal). Criteria 1, 3, 5 and 6 hold, and criterion 4 holds for sending. The problem is F-11, the very attack the story names ("neither the server nor another member can forge … by swapping keys"):
- The browser checks every incoming signature against the key the server serves *now*, not against the key it pinned. Under a key swap, the attacker's messages pass and get only a small badge, while the real sender's history fails and is hidden.
- In a browser without the pin, the forged message even gets the 🔏 mark.
- `SECURITY.md` says old messages "show as unverified". They are hidden as invalid.

Criterion 2 asks for "a clear unverified state, or refuse the message, when verification fails". Showing the attacker's text and refusing the genuine messages is the reverse of what a user can rely on. Judged strictly by the letter of the criteria, SEC-04 would be Verified with notes; it is marked Failed because F-11 is exactly the attack the story was written to stop.

**On v2** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) the story is verified ([RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md)):
- F-11, F-10 and F-09 are fixed ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)). The browser verifies against the pinned key: the forged message is held, the genuine ones stay 🔏, and sending is blocked. A rejected message no longer hides genuine ones, and the info panel shows the fingerprints.
- In a new browser, a chat with history now warns that the key doesn't match the earlier messages. A chat with no history still trusts the first key it sees, which is the residual risk.
- F-17, found during the v2 run, is fixed too ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)): a user's own new message could be shown twice and hidden.

## Manual checks

Done by hand, in [RESULTS-MANUAL](RESULTS-MANUAL.md):
- **M-9:** the server swaps bob's keys and posts as bob, watched in two browsers. The forgery is shown with a small badge, bob's genuine message is hidden, and Send is blocked (T-04.4, F-11). Fail.

Re-checked by hand on 6 Dec ([RECHECK-BY-HAND](RECHECK-BY-HAND.md#results)):
- **T-04.1:** both private keys are `extractable: false`, and `exportKey` as JWK and PKCS#8 fails with `InvalidAccessError` ([EV-RC.4](../evidence/screenshots/EV-RC.4-exportkey-refused.jpg)). Same as the automated run.

Still to do by hand:
- **T-04.9 in Burp:** intercept an E2E send and show that the request body is `{"v":2,"iv":…,"ct":…}`.
- **F-11 on v2 in two browsers:** the M-9 steps against v2 (listed in [RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md#still-to-do-by-hand)).
