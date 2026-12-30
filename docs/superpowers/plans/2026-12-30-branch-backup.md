# Branch Backup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every night each branch PC backs up its users' Desktop, Documents and Downloads, encrypted on the PC, to the branch distribution point (or HQ without one). The admin can restore a snapshot from the device page, and Reset/Install can restore one by themselves.

**Architecture:**
- **Core** holds the format, the store and the rules: blob ids, the chunked AES-GCM codec on `BackupCipher`, snapshots, retention by receive time, and the write-once file store used by both the DP and HQ.
- **Server** (`ServerGuard.Software/BranchBackup`) keeps the settings, the sets (home, sealed key), the nightly plan per PC, the restore orders, the alerts, and the HQ store endpoints.
- **DP agent** serves the store over its existing `HttpListener`.
- **Branch agent** (`ServerGuard.Agent/Backup`) runs the nightly backup and the restores through seams.

**Tech Stack:** .NET 10, xUnit, JsonFile + SecretBox (server), `HttpListener` (DP), PowerShell/WMI shadow copy (agent), React + MUI, i18n ar/en.

**Spec:** `docs/superpowers/specs/2026-12-30-branch-backup-design.md`

## Global Constraints

- **Agent version:**
  - feature `branch-backup` and command `backup-restore` need agent **1.27.0**: `AgentFeatures.MinBranchBackup = "1.27.0"`;
  - commands `AgentCommandTypes.BackupRestore = "backup-restore"`;
  - the agent asks for its plan only when it is ≥ 1.27.0, which it always is.
- **Branch and version:**
  - branch `branch-backup` in worktree `E:\sg-image`, built on `remote-windows-install`;
  - `Directory.Build.props` stays at 1.24.0 until Task 10, which bumps it to **1.27.0** for the installer.
- **Defaults:**
  - backups off;
  - retention 14 days (1–60);
  - window 22:00–06:00;
  - largest file 2 GB;
  - skipped extensions `.iso .vhd .vhdx .tmp .ost`;
  - per-branch HQ speed 10 Mbit/s;
  - DP backup quota 100 GB;
  - HQ quota 500 GB;
  - free-space floor 10 GB;
  - chunk 4 MB;
  - tickets 6 h;
  - an orphan or old-home set is dropped after 30 days;
  - the "no backup" alert fires after 3 days, for a PC that reported in the last 24 h.
- **Security:**
  - the set key never reaches the web, logs or audit;
  - tickets are `backup:{setId}:rw` (owner) or `backup:{setId}:ro` (restore);
  - blobs and snapshots are write-once (409);
  - the store folders are SYSTEM + Administrators only.
- **Audit:** `backup.branch.settings`, `backup.set.delete`, `device.backup-restore`. Policy `ManageDomain`.
- **Build and tools:**
  - no new NuGet packages;
  - 0 warnings;
  - contoso / 10.147.17.x only;
  - web tools run by path from `web/`;
  - never run the shadow copy or ACL code on the developer's PC (seams + unit tests).

## Review Focus

1. **Hostile PC.** A PC with a `:ro` ticket, or one PUTting over an existing id, must not change the store. A burst of new snapshots must not push out the history (retention by receive time). (Task 2: `Store_WriteOnce_*`, `Retention_Burst_KeepsHistory`; Task 5: `DpBackup_ReadOnlyTicket_CannotPut`.)
2. **Restore never overwrites.** An existing file gets ` (2)`, ` (3)`… (Task 6: `Restore_ExistingFile_GetsNewName`.)
3. **Branch link.** A UNC folder is never read. A set whose home is the DP never goes to HQ, even when the DP is off. (Task 6: `Run_SkipsUncFolders`; Task 3: `Plan_DpHome_DpOff_SkipsTonight`.)
4. **Full store.** A DP or HQ over quota or below 10 GB free answers 507. The run stops with "full" and the alert is raised. (Task 2: `Store_OverQuota_507`; Task 3: `Done_Full_RaisesAlert`.)
5. **Changed files only.** Unchanged path, size and mtime reuse the last blob without reading. A run cut short resends nothing that is already stored. (Task 6: `Run_UnchangedFile_NotRead`, `Run_BlobExists_NotSent`.)

---

### Task 1: Format and contracts (Core)

**Files:**
- Create: `src/ServerGuard.Core/Backup/BranchBackupModels.cs`
- Create: `src/ServerGuard.Core/Backup/BranchBackupFormat.cs`
- Modify: `src/ServerGuard.Core/Agents/AgentContracts.cs`
- Test: `tests/ServerGuard.Core.Tests/BranchBackupFormatTests.cs`

**Interfaces (produces):**
- `BackupStoreKinds { Dp = "dp", Hq = "hq" }`.
- `BackupStoreRef(string Kind, string Url, string Ticket, string? Thumbprint)`:
  - for `hq`, Url = `api/agent/backup/{setId}/` and Ticket = "";
  - for `dp`, Url = `https://{ip}:{port}/sg-dp/backup/{setId}/`.
- `BackupPlan(Guid SetId, string Key /*base64 32 bytes*/, BackupStoreRef Store, TimeOnly WindowStart, TimeOnly WindowEnd, int StartMinute, long MaxFileBytes, IReadOnlyList<string> SkipExtensions, int SpeedMbit /*0 = no limit*/)`.
- `BackupItem(string User, string Sid, string Folder, string Path /*relative to the folder*/, long Size, DateTimeOffset MtimeUtc, string BlobId)`.
- `BackupSnapshot(Guid Id, DateTimeOffset CreatedUtc, string Machine, IReadOnlyList<BackupItem> Items)`.
- `BackupDoneReport(Guid SetId, Guid? SnapshotId, DateTimeOffset At, int Files, long Bytes, long NewBytes, int Skipped, string? Error, bool Full)`.
- `BackupRestoreOrder(Guid SetId, Guid SnapshotId, string? User)`, with argument text `setIdN|snapshotIdN|user` and `TryParse`.
- `RestoreAccess(string Key, BackupStoreRef Store, int SpeedMbit)`.
- `BranchBackupFormat`:
  - `ChunkSize = 4 << 20`;
  - `BlobId(byte[] key, string sha256Hex) → string` (64 lowercase hex);
  - `IsId(string)`;
  - `EncryptAsync(Stream plain, Stream output, byte[] key, string blobOrSnapshotId, CancellationToken)`;
  - `DecryptAsync(Stream cipher, Stream output, byte[] key, string id, CancellationToken)`. It throws `BackupTamperedException` on any change.
- Envelope:
  - `SnapshotEnvelope(Guid Id, IReadOnlyList<string> BlobIds, string Payload /*base64 encrypted snapshot JSON*/)`;
  - `SealSnapshot(BackupSnapshot, byte[] key) → SnapshotEnvelope`;
  - `OpenSnapshot(SnapshotEnvelope, byte[] key) → BackupSnapshot`.
- `AgentFeatures.MinBranchBackup = "1.27.0"`, `AgentCommandTypes.BackupRestore` (in `All`, `MinimumFor` 1.27.0).

**Steps:**
- [ ] Test:
  - `Format_RoundTrip_MultiChunk`: a 9 MB stream comes back equal;
  - `Format_FlippedByte_Throws`: `BackupTamperedException`;
  - `Format_WrongId_Throws` (chunks are bound to the id);
  - `BlobId_DependsOnKey`: same sha with two keys gives different ids, and the same key gives a stable id;
  - `Snapshot_SealOpen_RoundTrip`: BlobIds = the distinct item blob ids;
  - `RestoreOrder_Argument_RoundTrip`, with and without a user.
- [ ] Run `dotnet test tests/ServerGuard.Core.Tests --filter BranchBackupFormat`. Expected: compile FAIL.
- [ ] Implement. The cipher id is a GUID: `new Guid(SHA256(id)[..16])`. Per chunk, write the chunk length (int32 LE), then `BackupCipher.EncryptChunk(chunk, index)`. A final empty chunk marks the end, so truncation is detected.
- [ ] Run the tests. Expected: PASS.
- [ ] Commit `"Branch backup: format and contracts"`.

### Task 2: Store and retention (Core)

**Files:**
- Create: `src/ServerGuard.Core/Backup/BranchBackupStore.cs`
- Test: `tests/ServerGuard.Core.Tests/BranchBackupStoreTests.cs`

**Interfaces (produces):**
- `BackupStoreResult { Ok = 200, Created = 201, NotFound = 404, Exists = 409, Full = 507, Bad = 400 }`.
- `BranchBackupStore(string root, Func<DateTimeOffset> now, Func<long> freeBytes, long quotaBytes)`:
  - `HasBlob(Guid set, string id)`;
  - `PutBlobAsync(set, id, Stream, long length, ct) → BackupStoreResult`. It writes `.partial` first, then moves the file, and refuses if the store is over quota or below the 10 GB floor;
  - `OpenBlob(set, id) → Stream?`;
  - `PutSnapshotAsync(set, Guid id, Stream json, ct)`. It records the receive time in `{set}\snapshots\{id}.received`, then applies the retention;
  - `Snapshots(set) → IReadOnlyList<(Guid Id, DateTimeOffset Received, long Bytes)>`;
  - `OpenSnapshot(set, id)`;
  - `SetBytes(set)`;
  - `Sets()`;
  - `DeleteSetsExcept(IReadOnlySet<Guid> keep)`;
  - `BytesUsed()`.
- `BackupRetention.Keep(IReadOnlyList<(Guid Id, DateTimeOffset Received)> snapshots, DateTimeOffset now, int days) → IReadOnlySet<Guid>`: everything received in the last `days`, plus the newest.
- Constants `BranchBackupRules.FreeFloorBytes = 10 GB`, `DefaultRetentionDays = 14`, `TicketLife = 6 h`, `DropAfter = 30 d`, `NoBackupAlertAfter = 3 d`.
- Tickets: `BranchBackupRules.Scope(Guid set, bool write) → "backup:{setN}:rw|ro"`, used with the existing `DpTickets.Issue/Verify`, which take the scope in place of the sha.

**Steps:**
- [ ] Test:
  - `Store_PutGet_RoundTrip`;
  - `Store_WriteOnce_BlobExists_409_Unchanged`;
  - `Store_WriteOnce_SnapshotExists_409`;
  - `Store_OverQuota_507` and `Store_BelowFreeFloor_507`;
  - `Retention_KeepsDaysAndNewest`;
  - `Retention_Burst_KeepsHistory`: 20 snapshots received today plus 5 from 10 days ago, days 14, all kept;
  - `Store_Prune_DeletesUnusedBlobsOnly`: a blob used by a kept snapshot stays; the blob ids come from the envelope;
  - `Store_DeleteSetsExcept`;
  - `Store_BadIds_400` (path traversal: a non-hex id, `..`).
- [ ] Run. Expected: compile FAIL.
- [ ] Implement. Layout: `{root}\{setN}\blobs\{id}` and `{root}\{setN}\snapshots\{idN}.json` (the envelope), plus `.received`.
- [ ] Run. Expected: PASS.
- [ ] Commit `"Branch backup: write-once store and retention"`.

### Task 3: Server service (sets, plans, restore orders, alerts)

**Files:**
- Create: `src/ServerGuard.Software/BranchBackup/BranchBackupService.cs`
- Modify: `src/ServerGuard.Software/SoftwareModule.cs` (DI)
- Test: `tests/ServerGuard.Core.Tests/BranchBackupServiceTests.cs`

**Interfaces:**
- Consumes:
  - `DistributionPointService.Get(branchId)`;
  - the working-DP rule (seen within 30 min, sync not failing) via a new `DistributionPointService.WorkingDp(Guid branchId) → (DistributionPoint Dp, string Key, string Ip)?` for a client agent;
  - `AgentRegistry`, `SecretBox`, `IAlertService` (or the alert API ResetJoinService uses), and `Branches` (subnet → branch, like `JoinService`).
- Produces:
  - `BranchBackupSettings` (Enabled, RetentionDays, WindowStart, WindowEnd, MaxFileGb, SkipExtensions, HqQuotaGb, BranchSpeedMbit: dictionary branchId → Mbit);
  - `BackupSetView(Guid Id, string Machine, Guid BranchId, string Branch, string Home /*dp|hq*/, Guid? DpAgentId, DateTimeOffset CreatedUtc, DateTimeOffset? LastUtc, int Files, long Bytes, string? LastError, bool Full, string State /*ok|late|error|old-home*/)`;
  - `BranchBackupService`:
    - `Settings()` and `Save(settings, actor)`;
    - `PlanFor(Guid agentId, DateTimeOffset now) → BackupPlan?`. It returns null when backups are off, for a server or DC, an agent under 1.27.0, a PC not in a branch, a DP-home set whose DP is not working (**skip tonight**), or a home with no room;
    - `Done(Guid agentId, BackupDoneReport)`;
    - `Sets()`, `SetsOf(machine)`, `SetsForDp(Guid dpAgentId) → IReadOnlyList<Guid>`, `HqSets()`;
    - `Delete(setId, actor)`;
    - `OrderRestore(targetAgentId, setId, snapshotId, user, actor) → AgentCommand`. It queues `backup-restore` and records the order;
    - `RestoreAccessFor(agentId, setId) → RestoreAccess?` (key and `:ro` store) only for the owner or an open order;
    - `MayAccessHq(agentId, setId, write) → bool`;
    - `Evaluate(now)` for the alerts and the 30-day drops;
    - `LatestSnapshot(setId)`.

**Rules:**
- The set key is `(branchId, machine upper)`. A new set is made on the first plan, with home = DP when the branch has a DP, else HQ.
- A home that no longer matches (DP set, replaced or removed, or added) makes a new set and marks the old one `old-home`. The old set is dropped after 30 days.
- Speed for an HQ home = branch limit ÷ the number of that branch's PCs whose set home is HQ (at least 1). StartMinute is a stable hash of the machine name, spread over the window.
- `Done` with `Full` raises alert `backup:full:{home}`. `Evaluate` raises `backup:late:{setId}` when the last snapshot is older than 3 days and the PC reported in the last 24 h, and clears it on the next snapshot.

**Steps:**
- [ ] Test:
  - `Plan_Off_Null`;
  - `Plan_Server_Null`;
  - `Plan_OldAgent_Null`;
  - `Plan_BranchWithDp_DpHome_RwTicket`;
  - `Plan_DpHome_DpOff_SkipsTonight`;
  - `Plan_NoDp_HqHome_SpeedShared`: 2 PCs with 10 Mbit each get 5;
  - `Plan_DpAdded_NewSet_OldHome`;
  - `Plan_Reenrolled_SameMachine_SameSet`;
  - `Done_RecordsSnapshot`;
  - `Done_Full_RaisesAlert`;
  - `Evaluate_ThreeDaysLate_Alert_ThenCleared`;
  - `Evaluate_DropsOrphanAfter30Days`;
  - `Restore_OrderQueuesCommand_AndGrantsReadOnly`;
  - `RestoreAccess_OtherAgent_NoOrder_Null`;
  - `Key_NeverInViews`: the serialized views have no key.
- [ ] Run. Expected: compile FAIL.
- [ ] Implement. Storage is `{data}\branch-backup\sets.json` and `settings.json`, with keys sealed.
- [ ] Run. Expected: PASS.
- [ ] Commit `"Branch backup: server sets, plans and restore orders"`.

### Task 4: Server endpoints, DP settings, the HQ store, reset/install restore

**Files:**
- Create: `src/ServerGuard.Software/BranchBackup/BranchBackupEndpoints.cs`
- Modify:
  - `src/ServerGuard.Core/Distribution/DistributionContracts.cs`:
    - `DpAgentSettings` gains `long BackupQuotaBytes = 0, IReadOnlyList<Guid>? BackupSets = null`;
    - `DpStateReport` gains `IReadOnlyList<DpBackupSetState>? Backup = null` with `DpBackupSetState(Guid SetId, int Snapshots, long Bytes)`;
    - DP settings get `BackupQuotaGb` (default 100) in `DistributionPoint` and `DpRequest`.
  - `DistributionPointService.cs`.
  - `src/ServerGuard.Infrastructure/Join/ResetJoinService.cs`: `ResetJob.RestoreSetId (Guid?)`; the start requests gain `bool RestoreBackup = false`; when a job reaches `completed` with a set, it calls a `Func<Guid newAgentId, Guid setId, Task>? OnCompletedRestore` hook (wired to `BranchBackupService.OrderRestore` of the latest snapshot in DI).
  - `ResetJoinEndpoints.cs`.
  - `SoftwareModule.cs`.
- Test: `tests/ServerGuard.Core.Tests/BranchBackupEndpointTests.cs` (service-level, the way earlier endpoint tasks tested through services) and the additions in `ImageJoinServiceTests`.

**Endpoints:**
- Web (`ManageDomain`):
  - `GET/PUT /api/branch-backup/settings` (audit `backup.branch.settings`);
  - `GET /api/branch-backup/sets`;
  - `DELETE /api/branch-backup/sets/{id}` (audit `backup.set.delete`);
  - `GET /api/agents/{id}/backup` (this machine's sets plus the branch's other sets with their snapshots);
  - `POST /api/agents/{id}/backup-restore {setId, snapshotId, user?}` (audit `device.backup-restore`).
- Agent:
  - `GET /api/agent/backup/plan` (204 = no run tonight);
  - `POST /api/agent/backup/done`;
  - `GET /api/agent/backup/restore/{setId}` → RestoreAccess (key and `:ro` store), 403 without an order;
  - HQ store under `/api/agent/backup/{setId}/`: `blobs/{id}` (HEAD, GET, PUT), `snapshots` (GET list), `snapshots/{id}` (GET, PUT). It uses `BranchBackupStore` at `{data}\branch-backup\store` with the HQ quota, and `MayAccessHq` (PUT only for the owner).
- DP settings carry `BackupQuotaBytes` and `BackupSets = SetsForDp(dp agent)`. The DP state report's `Backup` updates the set sizes.

**Steps:**
- [ ] Test:
  - `HqStore_OwnerPuts_OtherAgentForbidden`;
  - `HqStore_RestoreOrder_ReadOnly`;
  - `DpSettings_CarryBackupSets`;
  - `DpState_UpdatesSetSizes`;
  - `ResetJob_RestoreBackup_OrdersRestoreOnCompleted`;
  - `ImageJob_RestoreBackup_OrdersRestoreOnCompleted`;
  - `ResetJob_NoSet_NoRestore`.
- [ ] Run. Expected: compile FAIL.
- [ ] Implement.
- [ ] Run, and build `src/ServerGuard.Api`. Expected: PASS, 0 warnings.
- [ ] Commit `"Branch backup: endpoints, HQ store and restore after reset/install"`.

### Task 5: DP agent serves the store

**Files:**
- Create: `src/ServerGuard.Agent/Distribution/DpBackupHandler.cs`
- Modify: `DpServer.cs` (route `/sg-dp/backup/` to the handler; allow HEAD and PUT on that prefix only), `DistributionPointManager.cs` (store at `{dpFolder}\backup` with an ACL, `DeleteSetsExcept(settings.BackupSets)`, per-set state in the report).
- Test: `tests/ServerGuard.Core.Tests/DpBackupHandlerTests.cs`

**Interfaces (produces):**
- `DpBackupHandler.Parse(string method, string path, string? ticket, string ticketKey, DateTimeOffset now) → DpBackupRequest(int Status, Guid Set, string Kind /*blob|snapshot|list*/, string? Id, bool Write)`:
  - 403 for a ticket that is wrong, expired or has the wrong scope;
  - 403 for a write with a `:ro` ticket;
  - 400 for a bad path.
- `DpBackupHandler.ServeAsync(DpBackupRequest, Stream body, long length, BranchBackupStore store, Stream response, ct) → int status`.

**Steps:**
- [ ] Test:
  - `DpBackup_RwTicket_PutBlob_201`;
  - `DpBackup_ReadOnlyTicket_CannotPut`;
  - `DpBackup_OtherSetTicket_403`;
  - `DpBackup_Head_Exists_200_Missing_404`;
  - `DpBackup_ListSnapshots`;
  - `DpBackup_BadPath_400`;
  - `DpBackup_Full_507`;
  - `Manager_DeletesUnlistedSets`.
- [ ] Run. Expected: compile FAIL.
- [ ] Implement. The concurrency cap is the server's existing 4 slots, shared.
- [ ] Run. Expected: PASS.
- [ ] Commit `"Branch backup: the distribution point serves the store"`.

### Task 6: Agent backup and restore runners (seams)

**Files:**
- Create: `src/ServerGuard.Agent/Backup/BranchBackupRunner.cs`, `BackupRestoreRunner.cs`, `IBackupSeams.cs`
- Test: `tests/ServerGuard.Core.Tests/BranchBackupRunnerTests.cs`

**Interfaces (produces):**
- `IBackupFiles`:
  - `ProfilesAsync() → IReadOnlyList<UserProfile>` (Part 1's record);
  - `OpenShadowAsync(IReadOnlyList<string> volumes, ct) → IAsyncDisposable shadow` with `Map(path)`;
  - `EnumerateFiles(string folder) → IEnumerable<(string RelPath, long Size, DateTimeOffset Mtime)>`;
  - `OpenRead(string path) → Stream`;
  - `OnMains() → bool` / battery ≥ 40 %.
- `IBackupStoreClient` (per plan store):
  - `HasBlobAsync(id)`;
  - `PutBlobAsync(id, Stream encrypted, long len)`;
  - `PutSnapshotAsync(SnapshotEnvelope)`;
  - `ListSnapshotsAsync()`;
  - `GetSnapshotAsync(id)`;
  - `GetBlobAsync(id, Stream target)`.
  - It throws `BackupStoreFullException` on 507 and `BackupStoreGoneException` on 403/404 for the set.
- `BranchBackupRunner.RunAsync(BackupPlan plan, BackupSnapshot? last /*opened from the store's newest*/, IBackupFiles files, IBackupStoreClient store, string machine, DateTimeOffset now, CancellationToken ct) → BackupDoneReport`.
- `BranchBackupRunner.Due(BackupPlan, DateTimeOffset localNow, DateOnly? lastRunNight) → bool`: inside the window, past StartMinute, not run this night.
- `BackupRestoreRunner.RunAsync(BackupRestoreOrder, RestoreAccess, IBackupFiles, IRestoreTarget target, IBackupStoreClient, DateTimeOffset now, ct) → (bool Ok, string Summary)`. `IRestoreTarget` provides `Exists(path)`, `CreateAsync(path, Stream)`, `SecureUserFolder(path, sid)`.
- `BackupRestoreRunner.TargetPath(DateTimeOffset now, string user, string folder, string rel, Func<string, bool> exists)`: `C:\Restored-yyyy-MM-dd\{user}\{folder}\{rel}`, with ` (2)`, ` (3)` before the extension.

**Steps:**
- [ ] Test (fakes):
  - `Run_SkipsUncFolders`;
  - `Run_FolderOnD_ShadowsBothVolumes`;
  - `Run_SkipsBigAndExtensions_CountsSkipped`;
  - `Run_UnchangedFile_NotRead`;
  - `Run_BlobExists_NotSent`;
  - `Run_NewFile_EncryptedAndSent` (the store sees no plaintext);
  - `Run_LockedFile_Skipped_NotFailed`;
  - `Run_StoreFull_ReportsFull_NoSnapshot`;
  - `Run_WritesSnapshot_LastStep`;
  - `Due_WindowAcrossMidnight`;
  - `Due_OncePerNight`;
  - `Restore_ExistingFile_GetsNewName`;
  - `Restore_OneUser_Only`;
  - `Restore_SecuresEachUserFolder`;
  - `Restore_TamperedBlob_CountsFailed_GoesOn`.
- [ ] Run. Expected: compile FAIL.
- [ ] Implement.
- [ ] Run. Expected: PASS.
- [ ] Commit `"Branch backup: agent backup and restore runners"`.

### Task 7: Agent Windows implementation and wiring

**Files:**
- Create:
  - `src/ServerGuard.Agent/Backup/WindowsBackupFiles.cs`: a shadow copy per volume through PowerShell `(Get-CimClass Win32_ShadowCopy).Create`, mapped through `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`, deleted on dispose; `Win32_Battery`;
  - `WindowsRestoreTarget.cs`: icacls `/inheritance:r /grant:r *{sid}:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /setowner`;
  - `HttpBackupStoreClient.cs`: DP with the pinned thumbprint and ticket header, or HQ through `ServerClient`, with a token-bucket limit via `ThrottledCopy`;
  - `BranchBackupManager.cs`: `Tick(client, agentId, secret, ct)` every 10 min; plan, `Due`, run once a night, report.
- Modify:
  - `ServerClient.cs`: `GetBackupPlanAsync`, `ReportBackupDoneAsync`, `GetRestoreAccessAsync`, and the HQ store calls;
  - `AgentWorker.cs`: the tick, plus the `backup-restore` command in the background with the result as the command result.
- Test: `ImageFacts`-style parser tests for anything parsed: `ShadowCopy_ParseDeviceObject`, `Battery_Parse`.
- [ ] Test, Run (FAIL), Implement, Run (PASS).
- [ ] Build `src/ServerGuard.Agent`. Expected: 0 warnings.
- [ ] Commit `"Branch backup: Windows implementation"`.

### Task 8: Web

**Files:**
- Create: `web/src/pages/backup/BranchBackupTab.tsx`, `web/src/pages/backup/DeviceBackup.tsx` (card and restore dialog)
- Modify:
  - `web/src/api.ts`: types;
  - `web/src/i18n.ts`: en and ar;
  - `JoinDevices.tsx`: the "Branch backup" tab;
  - `Agents.tsx`: the card under the reset panel;
  - `ResetJoin.tsx` and `ImageJoinDialog.tsx`: the "Restore the last backup when the PC is back" checkbox, default on when there is no data drive and the PC has a snapshot; it sends `restoreBackup`;
  - the DP dialog: the backup quota field.
- [ ] Run `tsc -b`, `eslint .` and the `vite build`. Expected: clean.
- [ ] Preview on a dev-data copy on port 5181, Arabic RTL and English LTR.
- [ ] Commit `"Branch backup: web"`.

### Task 9: Docs and full check

- [ ] `deploy/INSTALL.md`: a section "نسخ احتياطي لأجهزة الفروع (agent 1.27.0)" before the fresh-Windows section. It covers: turning it on, where the copies go, what is skipped, restoring, after Reset/Install, alerts, and the lab checklist (a DP-home run, an HQ-home run with the speed limit, a DP off for a night, a locked PST, a restore with the ACL checked by another user, a 507).
- [ ] Run `dotnet build -c Release` and `dotnet test`. Expected: 0 warnings, all green.
- [ ] Commit `"Branch backup: install notes"`.

### Task 10: Release 1.27.0 and Setup.exe

- [ ] Merge `main` into `branch-backup` in the worktree (`git merge main`). Fix any conflicts; tests green.
- [ ] Bump `Directory.Build.props` to `1.27.0` and the README's version. Add a version section at the top of `deploy/INSTALL.md`: "الإصدار 1.27.0: Reset وانضمام، نقطة توزيع للفرع، تسطيب ويندوز جديد، ونسخ احتياطي للفروع". Commit `"ServerGuard 1.27.0: reset and join, branch distribution point, fresh Windows install and branch backup"`.
- [ ] Run `deploy\Build-Package.ps1` (unsigned unless a certificate is set up on this PC). Expected: `artifacts\ServerGuard-Setup-1.27.0.exe` and the zip, with tests run by the script.
- [ ] Bring `main` up to the branch only by fast-forward, and only if the shared checkout's working tree has no changes to the files the merge touches. Otherwise leave `main` alone and say so. No push.
