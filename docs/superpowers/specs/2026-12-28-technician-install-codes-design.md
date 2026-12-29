# Technician install codes (one-time code from Telegram)

Date: 2026-12-28 · Status: draft for approval

## Intent

Technicians install programs on users' PCs by hand. Today the only ways are the domain admin password (blocked on
workstations by "ServerGuard Admin Tiering", and unsafe to type on a user PC) or the LAPS local admin password
(slow: open LAPS, copy a long password). The user wants **one uniform way**: the technician at the PC proves who they
are with a short code, and the ServerGuard Agent (already running as SYSTEM) runs the installer.

A technician is always at the PC (decided). The proof is a **one-time code from Telegram** (decided), not a shared
password: a shared password, once seen or keylogged, would let anyone install anything as SYSTEM on every PC.

## Goals

- Right-click any `.exe` or `.msi` on a domain PC → **Install with ServerGuard** → small window: file name, signer
  (or "not signed"), a code box. Correct code → the installer starts with admin rights, in the technician's view,
  so they can click through its screens.
- The technician gets the code from the ServerGuard Telegram bot: `/install PC-12` (or a button on the device page
  in the web UI, same code).
- Code: 6 digits, bound to **one device**, valid **15 minutes**, usable for **several installs** on that device in
  that window, then dead. Requesting a new code for the same device kills the old one.
- Every request, wrong attempt and install is audited: who asked, device, file name, SHA-256, signer, result.

## Non-goals

- No "user asks, admin approves remotely" flow (a technician is always there).
- No shared/static password, no per-technician PIN.
- No offline installs: the PC must reach ServerGuard at the moment of the install.
- Not a replacement for Software Center (silent, assigned packages stay as they are).
- Does not give the signed-in user admin rights; only the chosen file runs elevated.

## Anti-goals (failure even if it "works")

- A code that works on another PC, after 15 minutes, or after a newer code was issued.
- The file being swapped between the check and the run (the agent must run its own copy, not the user's path).
- Guessable codes: brute force must be blocked.
- A domain admin password being typed on a workstation as part of this flow.
- A Defender detection waved through without the SuperAdmin's Telegram PIN, or exclusions left behind after the
  install.
- Any install on a domain controller through this flow.

## Approaches considered

| | How the technician proves who they are | Trade-off |
|---|---|---|
| **A. One-time code per device from Telegram (picked)** | `/install PC-12` → 6-digit code, 15 min, one device | Needs the phone each time; a leaked code is worthless elsewhere and soon dead |
| B. Personal PIN per technician | Static PIN checked by the server | Faster; a leaked PIN works on every PC until revoked |
| C. One shared password (original idea) | Same password everywhere | Simplest; no attribution, a leak compromises every PC |

The user picked A.

## Design

### Who may get a code (decided)
ServerGuard users whose roles allow it, checked with the roles of their last ServerGuard visit (same 7-day freshness
rule the Telegram threat buttons use). The Telegram account must be linked (existing link flow).

| Device kind (from the agent's report) | Who may get a code |
|---|---|
| Workstation (client Windows) | SuperAdmin, Helpdesk, DirectoryOperator |
| Member server | SuperAdmin only |
| Domain controller | Nobody: the bot and the web refuse ("install on a DC by signing in yourself") |

The server decides the kind when the code is issued and checks it again when the code is redeemed (refusal reason
`notAllowedOnThisDevice`).

### Telegram
- Text command `/install <device>` in the private chat with the bot. Device matched against enrolled agents by short
  machine name (case-insensitive); if several or none match, reply with the closest names, no code.
- Reply: `🔐 Install code for PC-12: 482 913 — valid 15 min, this device only.` (Arabic + English, like the other bot
  replies.)
- Rate limit: at most 10 codes per technician per hour.

### Web
Device page (Agents) gets an **Install code** button (same roles) that shows the code in a dialog. Same server
function, so one code per device at a time whichever way it was made.

### Server
- `InstallCodes` store: per agent `{ codeHash, issuedTo, issuedUtc, expiresUtc, failedAttempts }`. Codes stored hashed
  (they are short; hashing only keeps them out of the JSON file in clear).
- Agent endpoint `POST /api/agents/install-codes/redeem` (agent auth as the other agent calls):
  `{ code, fileName, sha256, signer, sizeBytes }` → `{ ok, reason?, issuedTo? }`.
  - Checks: the code belongs to **this agent**, not expired, not superseded.
  - 5 wrong codes on a device → that device's code is cancelled and further redeems for it are refused for 15 minutes.
  - On success the code stays valid until it expires (several installs allowed).
- `POST /api/agents/install-codes/revoke` (the Done button) and `POST /api/agents/install-codes/override`
  (asks for the override PIN: `{ code, fileName, sha256, threat }`); the redeem body gains an optional `overridePin`.
- Audit events: `install.code.issued`, `install.code.wrong`, `install.code.revoked`, `install.run` (with result and
  scan outcome), `install.override.requested`, `install.override.used`.
- Optional alert to Telegram/the live dashboard when a file that is **not signed** is installed (info level).

### Agent (SYSTEM service)
- Local named pipe `ServerGuard.Install` (only interactive users may connect; one request at a time).
- On a request `{ path, code }` from the helper:
  1. Copy the file to `%ProgramData%\ServerGuard Agent\install\<guid>\` (ACL: SYSTEM + Administrators only).
  2. SHA-256 of the copy; read its Authenticode signer.
  3. Defender scan of the copy (`MpCmdRun -Scan -ScanType 3 -File`), at most 5 minutes. Three outcomes (decided):
     - **Clean** → go on.
     - **Could not scan** (another antivirus, Defender off, timeout) → go on; the helper shows "⚠ This file was not
       scanned" and the audit records `scan: unavailable`.
     - **Detected** → stop and show the threat name in red. The helper offers **Install anyway** (see "Antivirus
       override" below); without it, nothing runs.
  4. Redeem the code with the server. Refused → tell the helper why (wrong / expired / blocked / not allowed on this
     device / server unreachable).
  5. Run the **copy** elevated in the signed-in session of the requesting user (SYSTEM token placed in that session),
     `.msi` via `msiexec /i`. Not silent: the technician clicks through it.
  6. Wait for exit (max 2 hours), report exit code to the server (audit), delete the copy.

### Antivirus override (decided: the user's own apps can be flagged by antivirus)
- Only when Defender **detected** something, and only if the code's owner is **SuperAdmin** (builder's call: a
  Helpdesk technician cannot wave a detection through).
- The helper shows a red warning: threat name, file name, SHA-256, signer, and "Installing this can infect the PC".
  The technician ticks "I understand" and presses **Install anyway**.
- The server sends a **second 6-digit PIN** to the code owner's Telegram: "⚠ Override antivirus for <file> on PC-12?
  PIN: 731 205 (5 min)". It is bound to that device **and that file's SHA-256**, single use. All other SuperAdmins
  linked to Telegram get an info message that an override was requested.
- With the PIN, the agent adds Defender exclusions **for the staged copy's folder and for the installer process
  only**, runs the install, and removes the exclusions when the installer exits (or after the 2-hour limit, or when
  the agent restarts and finds leftovers). Real-time protection itself is never turned off.
- Audit: `install.override.requested`, `install.override.used` (threat name, hash, who). Raised as a warning alert.
- Out of scope: permanent exclusions for the installed program's own folder (if the app is flagged when it runs
  later, that is set in Defender policy, not here).

### Helper (new small program on each PC)
- `ServerGuard.InstallHelper.exe` (Windows Forms, next to the agent). Registered as an Explorer right-click verb on
  `.exe` and `.msi` ("Install with ServerGuard" / "تثبيت عن طريق ServerGuard"), language from Windows.
- Shows file name, signer or "⚠ not signed", the code box, and the result. No admin rights of its own.
- After a code is accepted it shows "This code belongs to: <technician>". After the install it shows a **Done**
  button that ends the code at once (agent → server revoke), so the user cannot reuse it in the rest of the 15
  minutes (builder's call, from the review).
- Shipped and registered by the agent rollout (startup script copies it and writes the verb). Needs the new agent
  version to be rolled out.

## Constraints

- .NET 10; agent stays `net10.0`; the helper is a separate `net10.0-windows` WinForms project.
- No real company data in code, tests or docs (contoso, PC-12, 10.147.17.x).
- No downloads; Defender and Authenticode come with Windows.
- Arabic RTL + English for every new string (bot, helper, web).

## Known risk (accepted)

An installer running as SYSTEM with its window on the user's desktop can be abused while open (e.g. a "Browse…"
dialog). Accepted because a technician is present and a fresh code is needed; the window lasts only as long as the
install.

## Left to the builder

- Exact pipe protocol, store file layout, helper layout.
- How the SYSTEM process is put in the user's session (WTS / token APIs).
- How the rollout script registers the verb (HKLM classes for `exefile` and `Msi.Package`).
