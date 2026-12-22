# Decoy Access Tracking Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show who opened each ransomware decoy, from which IP, device or program, alert on mistakes and unknown IPs, and let the admin respond from the server.

**Architecture:** Pure parsing and classification live in Core (unit-tested). The server reads two kinds of Security log events (5145 and 4663) filtered to the decoy names. It maps IPs to known devices (agents, AD computers, ZeroTier members, the server, whitelisted networks). It stores per-decoy state and recent accesses, and raises one alert per decoy and actor. The UI on Security → Ransomware shows the state and offers server-side actions.

**Tech Stack:** .NET 10, xUnit, React + MUI 7 + react-query, i18next.

**Spec:** docs/superpowers/specs/2026-12-22-decoy-access-tracking-design.md

## Global Constraints

- Every action runs on the server. Nothing is sent to an agent.
- Read-only opens never trigger an automatic action. Only write, delete or rename keeps the existing automatic response (`RespondAsync`).
- One alert per decoy and actor. A repeat raises the count but never notifies again. A missing decoy alerts once per state change.
- ServerGuard's own process is never recorded as an access.
- Example data only (contoso, 10.147.17.x). No real company data.
- Arabic and English for every new string.
- Done when: `dotnet build ServerGuard.slnx` has 0 warnings, `dotnet test` passes, and web tsc, eslint and vite build are clean. Preview checked in AR (RTL) and EN (LTR), with dev-data backed up and restored.

**Call made against the spec:** "trusted networks" reuses the existing Security settings `Whitelist` (IP/CIDR list, already validated) instead of adding a second list. Only `TrustedPrograms` is new.

## Review Focus

- An IPv6 or `::ffff:`-mapped client address must still match a known IPv4 device. Test: `KnownIps_MapsIpv4MappedIpv6`.
- An access with no user (`-` or a machine account) must still be classified by IP, not dropped. Test: `Classify_NoUserUnknownIp_IsCritical`.
- A trusted program written with or without `.exe`, or with a full path, must match. Test: `Classify_TrustedProgram_PathAndExtIgnored`.
- 4663 events from ServerGuard's own hash check (`ServerGuard.exe`) must be ignored. Test: `Parse4663_OwnProcess_Ignored`.
- A burst of events (Explorer opens a file 3 to 6 times) must count as one access. Test: `Merge_BurstWithinWindow_IsOne`.

---

### Task 1: Core: parse, classify, merge (pure)

**Files:**
- Create: `src/ServerGuard.Core/Security/DecoyAccess.cs`
- Test: `tests/ServerGuard.Core.Tests/DecoyAccessTests.cs`

**Interfaces (Produces):**
- `record DecoyAccess(DateTimeOffset At, string Path, string Action /* read|write|delete */, string Source /* share|local */, string? User, string? Ip, string? Process, string? Device = null, bool KnownIp = false, string Verdict = "")`
- `static class DecoyEvents`:
  - `DecoyAccess? Parse5145(string xml, DateTime? time, IReadOnlySet<string> decoyPaths)`. The full path is `ShareLocalPath` (without `\??\`) + `RelativeTargetName`
  - `DecoyAccess? Parse4663(string xml, DateTime? time, IReadOnlySet<string> decoyPaths, string ownProcessPath)`
  - `IReadOnlyList<DecoyAccess> Merge(IEnumerable<DecoyAccess> items, TimeSpan window)`. Same Path, User, Ip, Process and Action within the window gives one item: the first, with the strongest action (delete > write > read).
- `static class KnownIps`: `bool Matches(string ip, IEnumerable<string> ipsOrCidrs)`. Strips `::ffff:`. CIDRs go through `IPNetwork.TryParse`.
- `enum DecoyVerdict { Trusted, Mistake, Unknown, Change, LocalProgram }`.
- `static class DecoyClassifier`: `(DecoyVerdict Verdict, DetectionSeverity Severity) Classify(DecoyAccess a, bool knownIp, IReadOnlyList<string> trustedPrograms)`. Rules, in order:
  1. Process matches a trusted program (file name, `.exe` stripped, case-insensitive) → Trusted / Low.
  2. Action is write or delete → Change / Critical.
  3. Source is share and the IP is not known → Unknown / Critical.
  4. Source is local → LocalProgram / Medium.
  5. Otherwise → Mistake / Medium.
- Mask decoding is the same as `ServerActivityCollectors.ParseShareEvent`: 0x10000 delete, 0x6 write, 0x1 read. For 4663 the mask is in `AccessMask`. User is `SubjectDomainName\SubjectUserName`, set to null when empty, `-` or ending in `$`.

- [ ] **Step 1: Write the failing tests.** `Parse5145_ReadFromShare` (user `CONTOSO\sara`, IP `10.147.17.21`, action read, Source share, Path resolved from share + relative name), `Parse5145_OtherFile_Null`, `Parse4663_LocalProcess` (Process `C:\Backup\agent.exe`, Source local), `Parse4663_OwnProcess_Ignored`, `Merge_BurstWithinWindow_IsOne` (3 reads + 1 delete within 5 s → 1 item, action delete), `KnownIps_MapsIpv4MappedIpv6`, `KnownIps_Cidr` (`10.147.17.0/24` matches `10.147.17.9`), `Classify_TrustedProgram_PathAndExtIgnored`, `Classify_ReadKnown_IsMistakeMedium`, `Classify_ReadUnknown_IsCritical`, `Classify_NoUserUnknownIp_IsCritical`, `Classify_Delete_IsChangeCritical`, `Classify_LocalRead_IsLocalProgramMedium`.
- [ ] **Step 2:** `dotnet test --filter DecoyAccessTests`. Expected: build fails because the types are missing.
- [ ] **Step 3:** Implement the types in `DecoyAccess.cs`.
- [ ] **Step 4:** Run the same filter. Expected: all pass.

### Task 2: Infrastructure: decoy state, auditing, restore, event reader

**Files:**
- Modify: `src/ServerGuard.Infrastructure/Security/CanaryService.cs`
- Create: `src/ServerGuard.Infrastructure/Security/DecoyAccessLog.cs`
- Modify: `src/ServerGuard.Infrastructure/Activity/ServerActivityCollectors.cs` (expose a status for the File System subcategory)
- Modify: `src/ServerGuard.Core/Security/ThreatDetection.cs` (`DetectionSettings.TrustedPrograms`, an `IReadOnlyList<string>`, default `[]`)
- Modify: `src/ServerGuard.Infrastructure/Security/SecurityStores.cs` (trim and dedupe `TrustedPrograms`, strip `.exe`)
- Test: `tests/ServerGuard.Core.Tests/DecoyAccessTests.cs` (log store tests)

**Interfaces (Produces):**
- `Canary` gains `string State = "ok"` (`ok|changed|missing`) and `DecoyAccess? Last = null`.
- `CanaryService`:
  - `Verify()` fires only when the state changes away from ok. It saves the state, and "ok" again on recovery.
  - `Task<Canary> RestoreAsync(string path, CancellationToken)` rewrites one decoy, updates its hash and sets state ok. It throws `KeyNotFoundException` for an unknown path.
  - `void RecordAccess(DecoyAccess a)` sets `Last` on the matching canary.
  - `DeployAsync` also calls `ApplyAuditAsync`.
  - `Task<string> ApplyAuditAsync(CancellationToken)` runs `auditpol /set` for Detailed File Share `{0CCE9244-69AE-11D9-BED3-505054503030}` and File System `{0CCE921D-69AE-11D9-BED3-505054503030}`, success only. It adds a success audit rule for Everyone on each decoy (`FileSystemRights.ReadData | WriteData | AppendData | Delete | WriteAttributes`) through `FileSecurity`/`SetAuditRule`.
  - `(bool Share, bool FileSystem) AuditStatus()`.
  - `IReadOnlyList<DecoyAccess> ReadEvents()` keeps its own cursor (it starts at the latest record) and runs two XPath queries: 5145 filtered by `EventData[Data[@Name='RelativeTargetName']='…']` for the 3 decoy names, and 4663 filtered by `EventData[Data[@Name='ObjectName']='…']` for each decoy path. It parses with `DecoyEvents`, ignores `Environment.ProcessPath` and merges with a 10 s window.
- `DecoyAccessLog` (file `security/canary-access.json`, newest first, 200 kept): `Add(IEnumerable<DecoyAccess>)`, `List(string? path, int take)`.
- `ActivityEndpoints` share-audit off: when `CanaryService.List().Count > 0`, return 400 "Decoy files need share auditing. Remove the decoys first."

- [ ] **Step 1: Write the failing tests.** `AccessLog_KeepsNewest200`, `AccessLog_FilterByPath`, `Settings_TrustedPrograms_Normalized` (`" Backup.EXE "` becomes `Backup`).
- [ ] **Step 2:** Run them. Expected: fail.
- [ ] **Step 3:** Implement. The event reader and auditing are Windows-only and are checked by hand in Task 5.
- [ ] **Step 4:** Run the tests. Expected: pass. Run `dotnet build`. Expected: 0 warnings.

### Task 3: API: known devices, alerts, responses, endpoints

**Files:**
- Create: `src/ServerGuard.Api/Security/KnownDevices.cs`
- Create: `src/ServerGuard.Api/Security/DecoyResponder.cs`
- Modify: `src/ServerGuard.Api/Security/SecurityMonitor.cs`
- Modify: `src/ServerGuard.Api/Endpoints/SecurityEndpoints.cs`, `src/ServerGuard.Api/Program.cs` (DI)
- Test: `tests/ServerGuard.Core.Tests/DecoyAccessTests.cs` (`DecoyAlerts` key and detail)

**Interfaces:**
- `KnownDevices.ResolveAsync(string? ip, CancellationToken) → (bool Known, string? Device, ZtRef? ZeroTier)` with `record ZtRef(Guid NetworkId, string NodeId)`. Sources, cached for 10 minutes:
  - the server's own IPs (`NetworkInterface`);
  - agent `LastIp` and `Last.IpAddresses`, mapped to `MachineName`;
  - AD computers' `IPv4Address`, mapped to `Name`;
  - for every ZeroTier network that has an account, its members' `IpAssignments`, mapped to `Name ?? NodeId` and `ZtRef`;
  - `Whitelist` CIDRs, which count as known with no device.
  A null IP (local access) is known. Failures in one source are logged and skipped.
- Core `static class DecoyAlerts`:
  - `string Key(DecoyAccess a)` returns `canary:{path}:{user ?? ip ?? process}`.
  - `string Title(DecoyAccess a, DecoyVerdict v)` gives "Decoy opened by {user} (by mistake?)", "Decoy touched from unknown IP {ip}", "Decoy changed by {user or ip}" or "Decoy opened by program {exe} on the server".
  - `string Detail(DecoyAccess a)` names the decoy, action, user, IP, device and program.
- `SecurityMonitor` tick (every 30 s):
  1. `ReadEvents()`.
  2. Resolve each access through `KnownDevices` and classify it.
  3. Add it to `DecoyAccessLog` and `RecordAccess`.
  4. Unless it is Trusted, add a `Detection("ransomware-canary", …)` and `alerts.Raise(Key, …)`.
  5. For a Change with a user, call `RespondAsync([user], …)` (the existing behavior, now with the real user).
  `HandleTripsAsync` only raises `canary:{path}:state` for changed or missing (once, through the state change), and no longer guesses users with `UsersWithOpenFilesAsync` when an access event for the same decoy came in the last 2 minutes. Deploy, Restore and Remove call `alerts.ResolveOthers("canary:" + path, [])`, or `"canary:"` for all.
- `DecoyResponder.RunAsync(string action, string? user, string? ip, CancellationToken) → string` (a message for the toast):
  - `disconnect` closes the user's SMB sessions (`Close-SmbSession -ClientUserName`);
  - `block-shares` calls `files.BlockUserAsync` and records a `RansomBlock` through `SecurityMonitor`, so Unblock works;
  - `disable-account` calls `directory.SetEnabledAsync(sam, false)`;
  - `block-ip` calls `firewall.BlockAsync(ip, "Decoy access", "manual", null, by)`;
  - `zerotier-remove` calls `JoinService.RejectAsync(net, node)` when `KnownDevices` finds a `ZtRef`.
  Missing inputs throw `ArgumentException`, which becomes a 400.
- Endpoints, all under `/api/security`:
  - `GET /canaries` now returns state and last access, plus `audit: {share, fileSystem}`;
  - `GET /canaries/access?path=` returns up to 20 entries;
  - `POST /canaries/restore {path}`, manage, audited `security.canary.restore`;
  - `POST /canaries/audit`, manage, audited `security.canary.audit`;
  - `POST /canaries/respond {action, user?, ip?}`, manage, audited `security.canary.{action}` with target user or IP.

- [ ] **Step 1: Write the failing tests.** `Alerts_KeyPerActor` (the same decoy with two users gives two keys), `Alerts_DetailNamesDeviceAndIp`.
- [ ] **Step 2:** Run them. Expected: fail.
- [ ] **Step 3:** Implement `DecoyAlerts` and the API pieces.
- [ ] **Step 4:** Run `dotnet build` and `dotnet test`. Expected: 0 warnings, all pass.

### Task 4: Web: Ransomware tab

**Files:**
- Modify: `web/src/api.ts` (types `Canary`, `DecoyAccess`), `web/src/pages/Security.tsx` (`Ransomware`), `web/src/i18n.ts` (en and ar, `sec.decoy.*`), the Security settings form (`trustedPrograms` field next to the whitelist)

The decoy table has these columns: share, file, state chip (ok green, changed or missing red), and last access ("time · user · IP (`dir="ltr"`) · device or program · read/write/delete" plus a verdict chip). The row opens a history (GET access).

Each row has action buttons. They appear only when they apply:
- Disconnect, Block on shares and Disable account, when there is a user;
- Block IP, when there is an IP that is not the server's;
- Remove from ZeroTier, when the backend says the IP is a ZeroTier member (`zeroTier: true` on the access);
- Restore, always.

Each action goes through `ConfirmDialog`. An audit-off banner has a "Turn on auditing" button.

- [ ] **Step 1:** Implement.
- [ ] **Step 2:** From `web/`, run `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js src` and `node node_modules/vite/bin/vite.js build`. Expected: clean.

### Task 5: Verify and commit

- [ ] Back up `artifacts/dev-data`. Seed `security/canaries.json` and `security/canary-access.json` with example accesses (`CONTOSO\sara` from `10.147.17.21` read; unknown `203.0.113.50` delete).
- [ ] In the preview (port 5180), check AR RTL and EN LTR: state, last access, history, action confirmations, and an action call that returns a sensible error in dev.
- [ ] Restore dev-data and stop the preview.
- [ ] Run the real event reader on this PC read-only (`ReadEvents` with no decoys returns empty). Do not change this PC's audit policy.
- [ ] Commit only after the user asks.
