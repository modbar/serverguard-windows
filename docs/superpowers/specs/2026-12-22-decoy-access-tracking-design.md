# Decoy files: who opened them, from where, and server-side response

## Why

ServerGuard places hidden decoy files (`!ServerGuard-canary.docx/.xlsx/.pdf`) in the root of every share. Today it
only notices when a decoy is **changed or deleted**, and it guesses the culprit from whoever has files open on the share
at that moment. Short opens are missed, so alerts say "the user could not be identified". A decoy that stays missing
raises the same alert every 5 minutes (one customer saw ×232).

The admin wants ServerGuard to know its own decoys, show for each one when it was last opened, by whom and from
which IP, raise an alert when a user opens one by mistake or an unknown IP touches one, and suggest isolating or
disconnecting. Every action runs from ServerGuard on the server, never on the user's PC.

## Goals

- Each decoy shows its state (in place / changed / missing) and its last access: time, user, IP, device, program,
  read / write / delete, over the network or on the server itself.
- Opens (reads) are detected, not only changes.
- Alert rules:
  - read by a user from a **known** device: warning ("opened by mistake?");
  - any access from an **unknown** IP: critical;
  - write, delete or rename: critical, plus the existing automatic response, now with the real user from the event;
  - a program on the server itself that is not trusted: warning for a read, critical for a change.
- One alert per decoy and person or program. Repeats raise its count but never notify again. A missing decoy alerts once, not every 5 minutes.
- Server-side actions on each access and alert, each audited: **disconnect the user** (close their SMB sessions),
  **block the user on all shares**, **disable the AD account**, **block the IP** in Windows Firewall, **remove the
  device from ZeroTier** (deauthorize the member that has that IP).
- **Restore** one decoy, or all of them (Deploy / refresh). Restoring closes the decoy's open alerts.
- Trusted programs (for example the backup tool) and trusted networks are set in Security settings. Trusted programs are recorded but never alerted.

## Non-goals

- Isolating the device itself through its agent (the admin picked "from the server only").
- Automatic action on read-only opens. Those only suggest actions.
- Decoys on branch PCs (shares on the main server only, as today).

## Approaches

1. **Windows audit events (chosen).** Detailed File Share auditing (event 5145) gives user, client IP, share, file
   and access for every network open. The server already enables it for the Activity page. A SACL on each decoy plus
   File System auditing (event 4663) gives user and program for access on the server itself. The events are queried
   by the exact decoy names, so nothing else is read.
2. **Poll open files (Get-SmbOpenFile) every few seconds.** This is today's approach. It misses short opens and gives no IP for local programs.
3. **FSRM reports.** These only see blocked writes, not opens, and give no IP.

Approach 1 is the only one that answers "who and from where" reliably.

## Design

- **Auditing.** Deploy / refresh turns on Detailed File Share (success) and File System (success) auditing, and puts
  a success SACL for Everyone on each decoy (read data, write data, append, delete, write attributes). The Ransomware tab shows
  whether auditing is on, with a button to turn it on. Turning off share auditing from the Activity page must not
  turn it off while decoys exist.
- **Reader.** It runs every 30 s in the security loop with its own cursor. It reads 5145 events whose
  `RelativeTargetName` is one of the decoy file names, and 4663 events whose `ObjectName` is one of the decoy paths.
  It ignores ServerGuard's own process, which hashes the decoys every minute. A burst of events from one actor on one decoy counts as one access.
- **Known IP.** An IP is known if it is one of the server's own addresses; an agent's IP; a ZeroTier member's
  assigned IP (cached 10 minutes); in the Whitelist (IP/CIDR, from settings); or the IPv4 address of a computer in
  AD (cached). Otherwise it is unknown. The device name comes from the agent, the ZeroTier member or reverse DNS.
- **State.** Each decoy keeps its state and last access. The last 200 accesses are kept in `security/canary-access.json`. The hash check sets the
  state on its own and alerts only on a state change.
- **Alerts.** Key `canary:{decoy path}:{user or ip or program}`. The title is in the alert, the detail names user,
  IP, device and program, and the access is also added as a Detection of kind `ransomware-canary`, so the existing
  "How to handle it?" guide applies.
- **UI (Security → Ransomware).** The decoy table shows share, file, state and last access. Each row has an access
  history (up to 20) and action buttons for the last access: the actions that apply (no account actions without a
  user, ZeroTier only when the IP is a member's) and Restore. Each action asks for confirmation. Arabic and English.
- **API.** `GET /api/security/canaries` (with state and last access), `GET /api/security/canaries/access`,
  `POST /api/security/canaries/restore`, `POST /api/security/canaries/respond` with action `disconnect | block-shares
  | disable-account | block-ip | zerotier-remove`. Manage permission, audited as `security.canary.{action}`.
- **Settings.** `TrustedPrograms` (exe names) is added to Security settings. Trusted networks reuse the existing
  `Whitelist` (IP/CIDR) instead of a second list (builder's call).

## Left to the builder

File layout, record names, the event-burst window (a few seconds) and the exact SACL rights mask.
