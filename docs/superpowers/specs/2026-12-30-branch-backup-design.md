# Branch backup: users' folders of branch PCs, kept on the branch distribution point

Date: 2026-12-30. Status: approved by the user ("تمام، امشي فيه لحد ملف التثبيت"). Part 2, piece 3 of 3
(distribution point → remote Windows install → branch backup). Builds on
`2026-12-29-branch-distribution-point-design.md`, `2026-12-29-reset-and-join-design.md` and
`2026-12-29-remote-windows-install-design.md`.

## Intent

Branch PCs have no backup today. The server backup (0.4.0) covers the server only, and Folder Redirection pushes
users' files over the slow branch link. When a branch PC is lost, its disk dies, ransomware hits it, or it is reset
or reinstalled without a second drive, the users' files are gone. The user wants the branch's PCs backed up in the
branch, on the branch distribution point, and the files brought back from ServerGuard.

The PC itself comes back with "Reset and join" or "Install fresh Windows and join" (Part 1, Part 2b). So only the
**users' files** are backed up, not the whole PC.

## Goals

- Every night each branch PC (agent 1.27.0) backs up its users' Desktop, Documents and Downloads, from a shadow copy
  (open files too), **encrypted on the PC**, to the branch's distribution point. A branch without a DP backs up to
  HQ instead, at night and within a speed limit.
- Only changed files travel: files are stored once by content, and each night's snapshot lists what it holds.
- Keep 14 days of nightly snapshots per PC (setting).
- From the device page: see the snapshots and **restore** one, from this PC's backup or another PC's backup in the
  same branch, into a new folder on the PC. Never over existing files.
- "Reset and join" and "Install fresh Windows and join" can restore the last snapshot by themselves when the PC comes
  back (a checkbox in their dialogs, on by default when the PC has no second drive and has a backup).
- An alert when a PC that is on has had no backup for 3 days.

## Non-goals

- Whole-PC images, Windows and programs (the PC comes back through Part 1 / 2b).
- Servers and domain controllers (the server backup covers them).
- A copy of the DP's backups to HQ (off-site). Room for later.
- Picking single files to restore in the web (a whole snapshot, or one user's folders, is restored).
- Folders other than Desktop, Documents and Downloads; mail stores outside them.

## Anti-goals (a failure even if it works)

- The DP (another branch PC) or HQ can read a user's files. They hold ciphertext only.
- A restore that writes over files the user has now.
- One PC's backup eating the DP's room for installers and the Windows image, or filling the DP's drive.
- Backups crossing the branch link by day, or without a speed limit.
- A user reading another user's restored files.

## Approaches

| Approach | How | Trade-off |
|---|---|---|
| **Content store per PC on the DP (chosen)** | Each file encrypted once, stored by an opaque id; a nightly encrypted snapshot lists the files. | Small nightly transfers, simple restore, DP cannot read anything. Own format to write. |
| robocopy mirror to a DP share | Plain copies on an SMB share. | Simple, but the DP reads everything, no history, no encryption. |
| Windows File History / wbadmin | Built-in tools to a network folder. | Per-user setup, no central view or restore, no encryption we control. |

## Design

### Settings (web: Join devices → Branch backup, `ManageDomain`)

- On/off (default **off** until the admin turns it on), retention 14 days (1–60), start window 22:00–06:00,
  largest file 2 GB (bigger files are skipped and counted), skipped extensions `.iso .vhd .vhdx .tmp .ost`.
- Per branch: HQ speed limit in Mbit/s (default 10) for branches without a DP.
- On the DP (its existing settings): backup quota in GB (default 100), separate from the installer quota. Free-space
  floor 10 GB as for content.

### Sets and where they live (builder check: my calls)

- A **set** is one PC's backups, by **branch + machine name** (not agent id: Reset and join and agent reinstalls
  re-enroll with a new agent id; the set follows the machine name). The agent now registered under that name owns it.
  A PC that comes back under a new name starts a new set; the reset/install job remembers the old set for its
  restore.
- Each set has one **home**, fixed when the set is made: the branch's DP if it has one, else HQ. A night when the home
  cannot take the run (DP off, full, failing) is **skipped**, not sent to HQ; the 3-day alert covers a DP that stays
  away. Dedup and retention are therefore per set on one store, and restore always knows where a set is.
- The DP is set, replaced or removed, or a DP is added to a branch whose sets are at HQ → the set's next run starts a
  **new set** on the new home (full upload, at night). The old set stays readable on its old store for 30 days, then
  HQ drops it.
- HQ keeps the list of sets. A set whose machine has not reported for 30 days, or that the admin deletes in the web
  (`backup.set.delete`), is dropped. The DP gets the list of its sets with its settings and deletes any folder of a
  set not on it; HQ deletes its own folders the same way.
- Restored files land in `C:\Restored-…`, outside the backed-up folders, on purpose: a restore is a one-off copy for
  the user to move what they need back.

### Keys

- One 32-byte key per backup set; the set keeps its machine name and branch for the web. HQ creates the key on first use and keeps it sealed with SecretBox. The key goes only
  to the agent of that set over its authenticated API, or to an agent HQ told to restore that set.
- The key is never shown in the web, logs or audit.

### Format

- Per file: `blobId = hex(HMAC-SHA256(setKey, sha256(plaintext)))` (the store sees no content hashes).
  Blob = the file in 4 MB chunks, each AES-256-GCM through `BackupCipher` (master key = set key, backup id = a
  GUID made from the blob id), so huge files stream.
- Snapshot = JSON `{id, createdUtc, machine, items:[{user, sid, folder, path, size, mtimeUtc, blobId}]}`, encrypted the
  same way (backup id = snapshot id), plus a plaintext list of the blob ids it uses, so the store can delete
  unused blobs without reading anything.
- Unchanged file (same path, size and mtime as in the last snapshot) → the same blob id, not read again.

### Nightly run (agent)

1. Inside the window, once a night, at a random minute (spread over the first hour), if the PC is on mains power or
   above 40 % battery.
2. Get the backup settings and a store from HQ (`GET /api/agent/backup/plan`): the DP (URL, ticket for
   `backup:{setId}` valid 6 h, thumbprint) when the branch has a working DP (as for packages) and the DP has room,
   else HQ with the speed limit.
3. Shadow copy of C: (`Win32_ShadowCopy.Create`), read files through it, delete it at the end. No shadow copy (VSS
   off) → read the live files and count the locked ones as skipped.
4. List the profiles' folders (Part 1's `UserFolderCopy` profile list). Folders redirected to a UNC path are
   **skipped** (the server backup covers the share, and reading it would cross the branch link). Folders on another
   fixed local drive are backed up, through a shadow copy of that drive. Skip by size and extension.
5. For each new or changed file: hash, encrypt, `HEAD` the blob (already there → skip), else `PUT` it.
6. `PUT` the snapshot. The store then applies the retention (below) and deletes blobs no kept snapshot uses.
7. Report to HQ `{snapshotId, createdUtc, files, bytes, newBytes, skipped, store}` (`POST /api/agent/backup/done`),
   or the error.
- A run cut short (PC off, outside the window) keeps the uploaded blobs; the next night finishes without resending.

### Speed (builder check: my calls)

- To the DP: LAN, no limit. To HQ: the branch's limit is shared: HQ gives each PC `limit / number of the branch's PCs
  backing up to HQ` (at least 1 Mbit/s) in its plan, and spreads their start minutes over the whole window.
- Restores run at once (no window). From the DP without a limit; from HQ at the branch's whole limit.

### Store protocol (DP and HQ, same shapes)

- DP: `https://dp:{port}/sg-dp/backup/{setId}/blobs/{blobId}` and `/snapshots/{snapshotId}`, methods HEAD/GET/PUT,
  plus `GET /sg-dp/backup/{setId}/snapshots`. Header `X-SG-Ticket` scoped to `backup:{setId}`. Files under
  `{dpFolder}\backup\{setId}\`, ACL SYSTEM + Administrators only. Over the backup quota or below the free-space floor
  → 507; the PC reports "the distribution point is full".
- HQ: the same paths under `/api/agent/backup/{setId}/…`, agent-authenticated, the agent must own the set or have a
  restore order for it. Files under `{data}\branch-backup\{setId}\`. **HQ quota** (setting, default 500 GB in
  total) and the same 10 GB free-space floor: over it → 507, as on the DP, and the "backup space is full" alert.
- **Against a PC that turned hostile (ransomware as SYSTEM) (builder check: my calls):**
  - Tickets name the agent and the access: `backup:{setId}:rw` for the owner's nightly run, `backup:{setId}:ro`
    for a restore order. A read-only ticket cannot PUT.
  - Blobs and snapshots are **write-once**: a PUT to an id that exists is answered 409 and changes nothing.
  - Retention is by the **store's own receive time**: the store keeps every snapshot it received in the last N days
    (N = the retention setting) plus the newest one, so a burst of new snapshots cannot push the history out.
  - Blobs are deleted only when no kept snapshot uses them.
- The DP reports per set `{setId, snapshots, bytes}` with its state, so HQ shows sizes and knows what it holds.

### Restore

- Device page → Backup card: last snapshot, size, store, and the snapshot list. **Restore…** opens a dialog: source
  = this PC's set (default) or another set from the same branch (by machine name), snapshot, and optionally one user.
  `ManageDomain`, audited `device.backup-restore`.
- HQ queues command `backup-restore` (`setId|snapshotId|user?`) to the target agent and lets it fetch that set's key
  and a store ticket for it.
- The agent writes into `C:\Restored-{yyyy-MM-dd}\{user}\{folder}\…`, never over an existing file (adds ` (2)`).
  Each user's folder: owner = that user's SID, ACL = that user + SYSTEM + Administrators, no inheritance.
- Reports progress and the result as a command result (files, bytes, failed).
- Reset/install dialogs: "Restore the last backup when the PC is back". The job stores the set id; when the job
  completes, HQ queues the restore of the newest snapshot to the new agent.

### Web

- Join devices → **Branch backup** tab: settings, a table of sets (machine, branch, store, last snapshot, size, state),
  and per branch the DP's backup use.
- Device page: Backup card (above). Arabic and English, RTL/LTR.

### Alerts

- "No backup for 3 days" (warning) for a set whose PC reported in the last 24 h, when backups are on. Cleared by the
  next snapshot.
- "Distribution point backup space is full" (warning), from the DP's 507s and its report.

### Audit

`backup.branch.settings`, `device.backup-restore`.

### Versions

Agent feature `branch-backup` and command `backup-restore` need agent **1.27.0** (same unreleased version as Part
2b). Older agents are left out and shown as "needs agent 1.27.0".

## Room for later

- A copy of each DP's sets to HQ at night (off-site).
- Single-file restore in the web, through the agent.
- Part 2b's temporary partition could restore a snapshot before the first sign-in.

## Left to the builder

- Class and file layout (Software/Distribution for the DP side, Join for the restore order, a new
  `ServerGuard.Agent/Backup`).
- Exact JSON names, shapes above.
- Battery check method, random start.
