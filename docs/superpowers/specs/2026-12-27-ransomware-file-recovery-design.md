# Restore files after ransomware — design

## Intent
ServerGuard already detects ransomware (Defender on a device, decoy files on the shares) and can isolate the device.
The missing last step is getting the company's files back. When ransomware is found, ServerGuard shows which shared
folders were hit, the last good backup from before the attack, and restores the damaged files **in place**, so users
can work again right away. Nothing is deleted: the damaged versions are moved to a quarantine folder.

## Goals
- A "case" per attack: device (when known), its addresses, user, when it started, the shared folders it touched.
- For each folder: the newest ServerGuard backup made before the attack, and what changed since the attack started:
  changed files, missing files, new files (ransom notes, encrypted copies with a new extension).
- Restore in place: changed and new files move to quarantine, the backup versions of changed (and, optionally,
  missing) files are written back. Files nobody touched since the attack stay as they are.
- A button to close the device's sessions on the shares before restoring.

## Non-goals / anti-goals
- No automatic restore; the admin starts it and confirms.
- Never delete a file: every replaced or unexpected file goes to quarantine with its relative path.
- Not a general "restore a folder" tool (Backup → Restore into a new folder stays for that).
- No restore of permissions (backups do not store ACLs; restored files inherit the folder's permissions).

## Approaches
Restore in place with quarantine (picked by the user) vs. into a new folder (the existing Backup restore; safe but
hours of manual work on a big share).

## Design

### Cases (`RansomCases`, Infrastructure, `recovery/ransom-cases.json`)
- `RansomCase(Id, Device?, AgentId?, Ips[], User?, StartedUtc, Source, Folders[], OpenedUtc, ClosedUtc?, ClosedBy?)`.
- Opened by:
  - a decoy changed or deleted over a share (SecurityMonitor, verdict Change): device, IP, user, folder = the decoy's share path;
  - a decoy found changed or missing (trip): folder = the decoy's share path, user = first suspect if any;
  - a Defender threat of kind ransomware on a device (MonitoringService): device, agent id, the agent's IPs, start = the
    threat's detection time (or now).
- On opening, the SMB open files of the device's IPs (or the user) are read once; the shares they lie in are added to
  `Folders` (a snapshot: later the evidence is gone).
- The same device (or, without a device, the same folder) within 24 hours joins the open case: folders are merged and
  the start is the earliest.
- Admins can add a share folder to a case and close a case.

### Scan (`RecoveryScan`, pure, tested)
- Threshold `T = StartedUtc − 15 minutes` (encryption may start before detection).
- Backup: newest archive created before `T` whose manifest has files under the folder. The archive path prefix of a
  folder is found by trying the folder and each parent `A`: `files/{FolderLabel(A)}/{path of the folder under A}/`.
- Compare manifest entries (path, size, modified) with the live folder (size, last write):
  - **Changed**: in backup and live, last write ≥ T and (size or last write differ) → restore.
  - **Missing**: in backup, not live → restore when "also restore missing files" is on (default on; files deleted on
    purpose after the backup come back too, which the page says).
  - **New**: live only, last write ≥ T → quarantine.
  - Everything else is kept.
- Result: counts, bytes, the backup used, and up to 50 examples per kind.

### Restore (`RansomRecovery`)
- One job at a time; scans again right before restoring.
- Refused for a folder that is a drive root, and when no backup is found.
- Quarantine: `{parent of folder}\ServerGuard-quarantine\{folder name}-{yyyyMMdd-HHmmss}\…` (outside the share).
- Changed and New live files are moved there; then the backup versions are extracted straight into place
  (`SgArchive.ExtractSelectedAsync`, temp file + move, hash checked, modified time restored).
- A file that cannot be moved (open, locked) is skipped and listed; it is not overwritten.
- Result: restored, quarantined, skipped with reasons, the quarantine folder. Audited `backup.ransom-restore`.

### Endpoints (`/api/ransom-recovery`)
- `GET /cases`, `GET /cases/{id}` (case, last scans, job state): ManageSecurity or ManageBackups (view).
- `POST /cases/{id}/scan`: ManageBackups. `POST /cases/{id}/restore {folder, includeMissing}`: ManageBackups, audited.
- `POST /cases/{id}/folders {path}`, `POST /cases/{id}/close`: ManageBackups, audited.
- `POST /cases/{id}/disconnect`: ManageSecurity: `Close-SmbSession -ClientComputerName` for each IP, audited.

### Web (Security → Ransomware → "Recover files")
- Cases newest first; per case: device, user, start, source; folders with backup, counts and examples; buttons
  Scan, Close sessions, Restore (confirm with counts), Add folder, Close case. Arabic and English.
- Ransomware and decoy alerts point to this page.

## Left to the builder
- Layout of the section; job progress shown as counts.
