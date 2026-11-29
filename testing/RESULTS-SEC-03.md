# SEC-03 Authorisation: results

Tested on v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27.

**The story:** only the members of a chat, with the right role, can read, change or manage it, and only staff can use moderation and admin functions. Nobody can reach other people's conversations by changing an ID in a request.

**The verdict on v1: Verified with notes.** No test could read or change another user's chats, raise its own rights or slip in a field it shouldn't set. The notes: a quarter of the routes don't go through the central policy module that the app's `SECURITY.md` describes (F-07), and blocking someone doesn't stop them in groups the two users already share (F-08). Neither was exploitable, and v2 keeps both as accepted: [Verdict](#verdict).

## How we tested it

An automated script, [`scripts/sec03.mjs`](scripts/sec03.mjs), signs in as several seeded users at once over HTTP and live Socket.IO connections, and tries every route and socket event with IDs that belong to someone else. A read of the route code backs it up ([EV-03 static](../evidence/EV-03-static.txt)). The seeded data it uses:
- direct chat 1 (alice and bob) and direct chat 2 (alice and carol);
- group 3, "Weekend Hikers" (alice the owner, bob a group admin, carol and dave);
- group 4, "Open Lounge" (everyone).

Each run makes new groups and users. Blocks, role changes and suspensions made during a run are undone before it ends. Two database writes set tests up and are marked `HARNESS` in the log: a stand-in E2E message with marker text instead of real ciphertext (sending a properly signed one is SEC-04's subject), and a report on that message, as if it had been filed before reporting E2E messages was forbidden. The main attack, changing IDs, was also done by hand in Burp Suite: M-6 in [RESULTS-MANUAL](RESULTS-MANUAL.md). The log is [EV-03](../evidence/EV-03-sec03.txt).

## Other people's chats (criterion 2)

### T-03.1 Changing IDs (IDOR): Pass
- **Risk:** insecure direct object reference. A user changes the chat, message or file number in a request and reads or changes someone else's conversation.
- **Test:** carol is not in chat 1. With chat 1's IDs, 23 chat, message and attachment routes gave her 404, with exactly the same body as an ID that doesn't exist. They cover reading, editing, deleting, reacting, pinning, members, roles, transfer, mute, read marks, search, uploads, the group picture and reporting. Chat 1's messages, members, pins and reactions were unchanged afterwards. carol also couldn't attach alice's file or reply to alice's message from her own chat. A file uploaded but not yet sent stays private to the uploader (another group member got 404 until it was sent). bob, a group admin, couldn't edit or delete alice's message (403).
- **Meaning:** changing a number in a request gets an outsider nothing, not even a hint, and no route was missed. Confirmed by hand in M-6.

### T-03.2 No hint that a chat exists: Pass
- **Risk:** the answer for "this chat exists but isn't yours" differs from "no such chat", so an attacker can map which chats exist.
- **Test:** an existing chat and a non-existent one gave the same status and body. The median times were 0.86 ms and 0.86 ms over 25 requests each.
- **Meaning:** an outsider can't tell a real chat from a missing one, by content or by timing.

### T-03.8 Live events of other chats: Pass (criteria 1, 2)
- **Risk:** a user joins another chat's live channel and receives its messages, or sends typing and read events into it.
- **Test:** as a control, alice's `typing` reached bob. carol's `typing` and `chat:read` for chat 1, and her `join`, `chat:join`, `subscribe` and `chat:subscribe` events, reached nobody. A new message in chat 1 reached bob's connection, not carol's.
- **Meaning:** the live channel follows the same membership rules as the pages: no listening in, no fake activity.

## Roles in a group (criterion 3)

### T-03.3 Owner, admin, member: Pass with a note
- **Risk:** an ordinary member, or a group admin, takes over a group: removes the owner, renames it, deletes it.
- **Test:** a member couldn't add, remove, change roles, rename, delete or transfer the group (403). A group admin couldn't remove or demote the owner, delete the group or transfer it (403), but could rename it and add or remove members (200). The owner can't leave while others remain (400). A removed member got a `chat:removed` event, no more messages, and 404 on the messages. **The note:** a group admin can make a member an admin but can't undo it; only the owner can demote or remove admins, as `SECURITY.md` says.
- **Meaning:** each role can do what it should and nothing more, and the owner always keeps control. A removed member is cut off at once.

## Site roles (criterion 4)

### T-03.4 Moderators and admins: Pass
- **Risk:** a moderator uses admin functions, staff remove each other, or the last admin locks everyone out of administration.
- **Test:** the moderator got 403 on 7 admin routes and the `/admin` page, and couldn't suspend the admin or himself through a report (suspending a plain user worked: 200). The only admin can't demote, suspend or delete himself, or delete his account (400 or 403). With two admins, when one was suspended, the other counted as the last active admin and couldn't delete her account (403). Roles were put back afterwards.
- **Meaning:** a moderator can't climb to admin, nobody can change their own role, and the site can't be left without an active admin.

### T-03.9 Signed-out users and plain users: Pass (criteria 1, 4)
- **Risk:** a page or API route forgets to check that the visitor is signed in, or that they are staff.
- **Test:** 27 API routes refused anonymous visitors (401), and 6 pages sent them to `/login`. 12 moderation and admin routes and pages refused a plain user (403).
- **Meaning:** nothing private is open to visitors who aren't signed in, and staff tools are closed to ordinary users.

## Blocking (criterion 5)

### T-03.5 Blocked users: Pass with a note (F-08)
- **Risk:** a blocked user keeps messaging, adding or watching the person who blocked them.
- **Test:** after bob blocked alice, these were refused in both directions: messages in their direct chat, a new direct chat, a contact request, a group with bob, adding bob to her group, bob's avatar, his profile (API and page) and finding him in search. Her typing over the live connection didn't reach bob. **The notes, both documented in `SECURITY.md`:** blocked users still share the groups they were both in (alice's group message reached bob), and a third person who is a group admin can add the blocker to the blocked user's group (200).
- **Meaning:** a block cuts off every direct way to reach someone. It doesn't reach into groups shared with other people (F-08).

## Fields a user mustn't set (criterion 6)

### T-03.6 Mass assignment: Pass
- **Risk:** mass assignment. A user adds a field like `"role":"admin"` to an ordinary profile update and the server saves it.
- **Test:** `PATCH /api/me` with `role`, `suspended_until`, `mfa_enabled`, `id`, `email`, `password_hash`, `__proto__` or `constructor` got 400 "Unexpected field" each time, and so did `owner_id`, `sender_id` and `status` on other endpoints. So did an admin sending `role` through the general user-edit route, which would have bypassed the role rules. Registration has no allow-list, but it ignored `role`, `mfa_enabled`, `suspended_until` and `id`. The JavaScript prototype was not polluted.
- **Meaning:** a request can only change the fields that route is meant to change, so nobody can make themselves an admin, lift their own suspension or switch off MFA by adding a field.

## Moderators and end-to-end chats (criterion 7)

### T-03.7 No E2E data for moderators: Pass
- **Risk:** reporting an end-to-end message hands its ciphertext or keys to the moderators, which breaks the promise that only the chat's members can read it.
- **Test:** reporting an E2E message got 400. A report forced in through the database (`HARNESS`) showed the moderator `snapshot: null` and `context: []`. The moderation list and both reports had no keys, ciphertext, IV, signature or wrapped keys. As a control, a report from a standard chat still showed its text and 7 messages of context. Public keys can be read through `GET /api/users/:id`, which is not a moderation route and is public by design.
- **Meaning:** moderation works for standard chats and gets nothing from end-to-end ones.

## The policy module (criterion 1)

### Static read of the routes: **Finding** (F-07)
- **Risk:** "deny by default" only holds if every route asks the policy module. A route that doesn't is open to every signed-in user.
- **Test:** 25 of the 80 routes never call the policy module. Most act only on the signed-in user, or are sign-in and public pages. The `me.manage` rule written for them is never used. Three routes handle other users with their own block check instead of the policy's (`/u/:username`, search and unblock). All of them behave correctly.
- **Meaning:** nothing is exposed today, but the safety comes from each handler being careful, not from the central rule `SECURITY.md` describes. A new route that forgets the policy call would be open to everyone signed in.

## Findings

Details are in [FINDINGS.md](FINDINGS.md).
- **F-07:** the policy module isn't called by every route (static read).
- **F-08:** blocking doesn't cover groups the two users share (T-03.5).

## Verdict

**SEC-03 on v1: Verified with notes.** Every test matched all seven criteria: no access across users or chats, no raising of rights, and no mass assignment. The notes:
- **F-07:** the claim behind criterion 1 is stronger than the code. `SECURITY.md` says routes call the policy and the default is deny. In fact a quarter of the routes don't call it, and what keeps them safe is that each handler only touches the signed-in user. So the AI's claim is inaccurate, although no exploit was found. It shows why the *structure* behind a claim is checked, not only the behaviour.
- **F-08:** the block rule stops at existing groups. `SECURITY.md` says so, and criterion 5 names "message the blocker". Read strictly, criterion 5 could be Failed for group messages. It is kept as a documented limitation, because the criterion lists direct actions and group membership is shared with other people.

**On v2** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) nothing changed for SEC-03: all 9 tests give the same results ([EV-R-03](../evidence/v2/EV-R-03.txt)), and F-07 and F-08 are accepted.

## Manual checks

Done by hand, in [RESULTS-MANUAL](RESULTS-MANUAL.md):
- **M-6:** IDOR as carol on chat 1: reading its messages, downloading its attachment, editing its message and adding a member all gave 404, the same as an ID that doesn't exist; carol's own chat gave 200 (T-03.1). Pass.

Re-checked by hand on 6 Dec ([RECHECK-BY-HAND](RECHECK-BY-HAND.md#results)):
- **T-03.6:** `PATCH /api/me` with `suspended_until`, `mfa_enabled`, `id` or `__proto__` got 400 "Unexpected field", the role stayed `user`, and registration ignored `role`, `mfa_enabled`, `suspended_until` and `id` ([EV-RC.2a](../evidence/screenshots/EV-RC.2a-patch-control-200.jpg) to [2g](../evidence/screenshots/EV-RC.2g-register-extra-fields-201.jpg)). Same as the automated run.

Still to do by hand:
- **T-03.4 in the UI:** sign in as `mod`, open `/admin` (403 page) and screenshot it.
