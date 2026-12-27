# Ransomware File Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Cases per ransomware attack, a scan of each hit folder against the last backup before it, and an in-place
restore that quarantines what it replaces.

**Spec:** docs/superpowers/specs/2026-12-27-ransomware-file-recovery-design.md

## Global Constraints
- Threshold = start − 15 min. Cases merge within 24 h. Never delete a file. Drive roots refused.
- Policies: view ManageSecurity or ManageBackups; scan/restore/folders/close ManageBackups; disconnect ManageSecurity.
- Audit: `backup.ransom-restore`, `backup.ransom-case.folder`, `backup.ransom-case.close`, `security.ransom-disconnect`.

## Review Focus
- Paths: folder labels for nested/UNC folders, case of paths, files with long paths or locked files.
- A file edited legitimately by another user after T is quarantined, not lost.
- Restore while the device still writes (sessions open): files changed again mid-restore.
- Archives from another vault / missing key; huge folders (100k files).
- Merge of cases from three signals arriving in any order.

### Task 1: Scan and selective extract (tested)
- `SgArchive.ExtractSelectedAsync(Stream, byte[] key, IReadOnlyDictionary<string, string> targets, ct) -> RestoreResult`.
- `RecoveryScan.Prefix(manifestPaths, folder)`, `RecoveryScan.Compare(entries, live, prefix, T) -> ScanResult`.
- Tests: changed/missing/new/kept; prefix for folder and parent label; extract only selected into mapped paths.

### Task 2: Cases, restore, wiring (tested where pure)
- `RansomCases` store (open/merge/add folder/close), `RansomRecovery` (scan, restore job, disconnect).
- SecurityMonitor and MonitoringService open cases; endpoints; DI.
- Tests: merge rules; restore end to end on a temp folder with a real archive (quarantine + restored content).

### Task 3: Web
- Security → Ransomware: Recover files section; api.ts; i18n en/ar. Checks as usual; preview ar/en.
