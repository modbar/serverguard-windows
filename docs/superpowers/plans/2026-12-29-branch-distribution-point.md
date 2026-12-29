# Branch Distribution Point Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One always-on agent PC per branch holds the branch's packages and serves them over HTTPS on the LAN; branch PCs download from it first, wait for it when it lacks a non-urgent file, and fall back to HQ when it is broken.

**Architecture:** HQ keeps per-branch DP settings and computes each DP's wanted list. The DP agent pulls content by SHA-256 from HQ inside its sync window (rate-limited, resumable) and serves it with `HttpListener` (http.sys) behind HMAC tickets that HQ issues. `AgentPackage` and `ResetKitInstaller` gain a `Sources` list; a shared agent downloader tries the DP, then HQ, and always checks the SHA-256.

**Tech Stack:** .NET 10 minimal APIs, xUnit, JsonFile storage, `HttpListener`, `netsh http`/`netsh advfirewall`, React + MUI, i18n (ar/en).

**Spec:** `docs/superpowers/specs/2026-12-29-branch-distribution-point-design.md`

## Global Constraints

- DP features need agent **1.26.0** on both the DP and the client: `AgentFeatures.MinDistributionPoint = "1.26.0"`. Older agents download from HQ exactly as today.
- Defaults: quota 100 GB, window 22:00–06:00 (DP local time), speed 20 Mbit/s (0 = unlimited), port 8531, free-space floor 10 GB, ticket life 6 h, DP "seen" = last report within 30 min, max 4 concurrent transfers, DP connect timeout 5 s, busy retry 1, 2, 4, 8, 15 min (cap 15), wanted list recomputed at most once an hour per DP.
- DP folder `{drive}\ServerGuard-DP` with `content\{sha}` and `partial\{sha}`; listener prefix `https://+:{port}/sg-dp/`; request `GET /sg-dp/content/{sha256}` with header `X-SG-Ticket`.
- Ticket = `base64url(agentId|sha256|expiresUtc-unix)` + `.` + `base64url(HMAC-SHA256(ticketKey, payload))`.
- "In the branch" = one of the agent's reported `Last.IpAddresses` is in the branch's `Subnets`; a branch needs ≥1 subnet to get a DP. HQ-seen `LastIp` and join history are not used.
- Settings change under `Policies.ManageDomain`; audit `branch.dp.set`, `branch.dp.remove`.
- No new NuGet packages. Build 0 warnings (warnings are errors). Real company data stays out (contoso, 10.147.17.x).
- Web node tools run by path from `web/` (the `&` in the repo path breaks npx).
- Work on branch `branch-distribution-point`, not main. No push, no release, no version bump (`Directory.Build.props` stays 1.24.0; the release that ships this bumps to 1.26.0).

## Plan rulings against the spec

- DP settings live in their own `distribution-points.json` keyed by branch id, not as a property on `Branch`: same data, and `JoinService` stays untouched (the spec leaves layout to the builder).
- The Urgent switch is per package only, not per assignment: the spec allows either ("package (or one assignment)"); one switch is enough for "this one can't wait".

## Review Focus

1. A DP whose last report is old or whose last sync failed must never make a client wait: it gets HQ. (Test in Task 3: `Sources_DpStale_GivesHq`, `Sources_DpFailing_GivesHq`.)
2. Ticket replay for another file or after expiry, and a ticket signed with a removed DP's old key, must be refused. (Task 1: `Ticket_OtherSha_Refused`, `Ticket_Expired_Refused`; Task 2: `Remove_ThenSet_NewKey`.)
3. A client outside the branch's subnets (e.g. only a ZeroTier IP 10.147.17.x) must not get DP sources or a waiting state. (Task 3: `Sources_ClientOutsideSubnets_GivesHq`.)
4. A sync cut mid-file resumes from `partial` with `Range` and a corrupted resume is thrown away, never moved into `content`. (Task 5: `Sync_ResumesPartial`, `Sync_HashMismatch_DeletesPartial`.)
5. Uninstall entries and packages for agents below 1.26.0 are untouched by DP logic. (Task 3: `Sources_Uninstall_Unchanged`, `Sources_OldClient_Unchanged`.)

---

### Task 1: Shared contracts, tickets and rules

**Files:**
- Create: `src/ServerGuard.Core/Distribution/DistributionContracts.cs`, `src/ServerGuard.Core/Distribution/DpTickets.cs`, `src/ServerGuard.Core/Distribution/DpRules.cs`
- Modify: `src/ServerGuard.Core/Software/SoftwareContracts.cs` (AgentPackage), `src/ServerGuard.Core/Join/ResetJoinModels.cs` (ResetKitInstaller), `src/ServerGuard.Core/Agents/AgentContracts.cs` (AgentFeatures)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointCoreTests.cs`

**Interfaces:**
- Produces:
  - `record PackageSource(string Url, string Ticket, string Thumbprint)`
  - `AgentPackage(..., IReadOnlyList<PackageSource>? Sources = null)` and `ResetKitInstaller(..., IReadOnlyList<PackageSource>? Sources = null)` (appended, optional)
  - `record DpAgentSettings(Guid BranchId, string Drive, long QuotaBytes, TimeOnly WindowStart, TimeOnly WindowEnd, int SpeedMbit, int Port, string TicketKey, IReadOnlyList<string> Subnets)`
  - `record DpContentItem(string Sha256, long Size, string Kind, string Name)`; `static class DpContentKinds { Package = "package" }`
  - `record DpStateReport(IReadOnlyList<string> Held, long BytesUsed, long FreeBytes, DateTimeOffset? LastSyncUtc, string? LastError, string? Thumbprint)`
  - `record DpFallbackReport(string Sha256, string Reason)`
  - `DpTickets.Issue(string key, Guid agentId, string sha256, DateTimeOffset expires) : string`; `DpTickets.Verify(string key, string? ticket, string sha256, DateTimeOffset now) : bool`; `DpTickets.NewKey() : string`
  - `DpRules.InWindow(TimeOnly now, TimeOnly start, TimeOnly end) : bool` (handles windows over midnight; start == end = always)
  - `DpRules.BusyDelay(int attempt) : TimeSpan` (1, 2, 4, 8, then 15 min)
  - `DpRules.PlanSync(IReadOnlyList<DpContentItem> wanted, IReadOnlyCollection<string> held, long quotaBytes, long freeBytes, long floorBytes) : DpSyncPlan` with `record DpSyncPlan(IReadOnlyList<DpContentItem> Download, IReadOnlyList<string> Delete, IReadOnlyList<DpContentItem> DoesNotFit)`; wanted order is kept; items that would exceed quota or the free floor go to `DoesNotFit`; held items not wanted go to `Delete` (and their space counts as freed).
  - `AgentFeatures.MinDistributionPoint = "1.26.0"`

- [ ] **Step 1: Write the failing tests** in `DistributionPointCoreTests.cs`:
  - `Ticket_RoundTrip_Verifies`; `Ticket_OtherSha_Refused`; `Ticket_Expired_Refused` (now = expires + 1 s); `Ticket_WrongKey_Refused`; `Ticket_Garbage_Refused` (`null`, `""`, `"a.b"`).
  - `InWindow_OverMidnight` (22:00–06:00: 23:00 true, 05:59 true, 06:00 false, 12:00 false); `InWindow_SameStartEnd_Always`.
  - `BusyDelay_Sequence` → 1, 2, 4, 8, 15, 15 minutes for attempts 0..5.
  - `PlanSync_KeepsOrder_StopsAtQuota` (quota 100, items 40/40/40 → download first two, third in DoesNotFit); `PlanSync_DeletesUnwanted_FreesSpace`; `PlanSync_RespectsFreeFloor` (free 15 GB, floor 10 GB, item 6 GB → DoesNotFit); `PlanSync_HeldNotDownloaded`.
- [ ] **Step 2: Run** `dotnet test tests/ServerGuard.Core.Tests --filter DistributionPointCoreTests` — Expected: build FAILS (types missing).
- [ ] **Step 3: Implement** the types above. Tickets use `HMACSHA256` and `CryptographicOperations.FixedTimeEquals`; base64url without padding.
- [ ] **Step 4: Run** the same filter — Expected: PASS. Run the whole suite — Expected: all green (the appended optional record parameters break no caller).
- [ ] **Step 5: Commit** `git commit -m "Distribution point: shared contracts, tickets and sync rules"` (only these files).

### Task 2: DP settings, wanted list and state on the server

**Files:**
- Create: `src/ServerGuard.Software/Distribution/DistributionPointService.cs`
- Modify: `src/ServerGuard.Software/SoftwareModule.cs` (DI registration only in this task)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointServiceTests.cs`

**Interfaces:**
- Consumes: Task 1 types; `JoinService` (branch list with `Id`, `Name`, `Subnets`), `JoinService.InSubnets(string?, IEnumerable<string>)`, `AgentRegistry` (`Get(id)`, `.Last.IpAddresses`, `.Last.AgentVersion`, `.Last.Disks`, `.LastSeen`), `SoftwareCatalog.ForComputerAsync`, `IResetKitPackages`, SecretBox (`secrets.Protect/Unprotect` as `JoinService` uses it), `TimeProvider`.
- Produces:
  - Stored class `DistributionPoint { Guid BranchId; Guid AgentId; string Drive; int QuotaGb = 100; TimeOnly WindowStart = 22:00; TimeOnly WindowEnd = 06:00; int SpeedMbit = 20; int Port = 8531; string ProtectedTicketKey; string? Thumbprint; DpStateReport? State; int FailedPasses; DateTimeOffset? StateUtc; string SetBy; DateTimeOffset SetUtc }`, in its own JsonFile `distribution-points.json`.
  - `record DpRequest(Guid AgentId, string Drive, int QuotaGb, string WindowStart, string WindowEnd, int SpeedMbit, int Port)`
  - `Task<DistributionPoint> SetAsync(Guid branchId, DpRequest req, string actor)` — throws `ArgumentException` (→ 400) when: branch has no subnets; agent not in the branch's subnets; agent below 1.26.0; agent is a domain controller (its machine name is in `GetDomainInfoAsync(ct).DomainControllers`, the call `RecoveryEndpoints` uses; if the directory can't be reached, the check is skipped); drive not in `Last.Disks`; quota < 10; port outside 1024–65535; window not `HH:mm`. Setting again on the same branch keeps the ticket key unless the agent changed. Setting an agent that is the DP of another branch → `ArgumentException`.
  - `Task RemoveAsync(Guid branchId, string actor)`; a later `SetAsync` creates a new ticket key.
  - `DpAgentSettings? SettingsFor(Guid agentId)` — null if the agent is no DP.
  - `Task<IReadOnlyList<DpContentItem>> WantedAsync(Guid branchId, CancellationToken ct)` — union of install entries from `ForComputerAsync` over branch agents (last-reported `LoggedOnUsers`), plus reset-kit AnyDesk/ZeroTier packages; distinct by SHA-256; smallest first; cached per branch for 1 h (`TimeProvider`).
  - `void ReportState(Guid agentId, DpStateReport r)` — stores state, thumbprint; `FailedPasses` +1 when `LastError` is set, reset to 0 otherwise.
  - `IReadOnlyList<DpStatusView> Status()` — per DP: branch, device name, `State` chip value (`synced` | `syncing` | `off` | `error` | `doesNotFit`), held/wanted counts, bytes used, quota, last sync, fallbacks in the last 7 days, waiting package names.
  - `void RecordFallback(Guid agentId, DpFallbackReport r)` (kept 7 days, in memory is fine).

- [ ] **Step 1: Write the failing tests:** `Set_NoSubnets_Refused`, `Set_AgentOutsideSubnets_Refused`, `Set_OldAgent_Refused`, `Set_UnknownDrive_Refused`, `Set_AgentAlreadyDpElsewhere_Refused`, `Set_Valid_Stored_AndSettingsFor`, `Remove_ThenSet_NewKey`, `Wanted_UnionOfBranchAgents_SmallestFirst`, `Wanted_IncludesResetKit`, `Wanted_ExcludesUninstall`, `Wanted_CachedForAnHour`, `ReportState_CountsFailedPasses`. Use fakes as `ResetJoinTests` does (agents at 192.168.20.x in subnet 192.168.20.0/24, ZeroTier IPs 10.147.17.x).
- [ ] **Step 2: Run** `--filter DistributionPointServiceTests` — Expected: build FAILS.
- [ ] **Step 3: Implement** `DistributionPointService` and register it as a singleton in `SoftwareModule`.
- [ ] **Step 4: Run** the filter — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: settings, wanted list and state on the server"`.

### Task 3: Where branch PCs download from (sources, waiting, urgent)

**Files:**
- Modify: `src/ServerGuard.Software/Distribution/DistributionPointService.cs`, `src/ServerGuard.Software/SoftwareCatalog.cs` (`SoftwarePackage.Urgent`, `SetUrgentAsync`), `src/ServerGuard.Software/SoftwareResetKitPackages.cs` or the reset-kit manifest builder in `ResetJoinService` (installers get sources)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointSourcesTests.cs`

**Interfaces:**
- Consumes: Task 2 service and state.
- Produces:
  - `SoftwarePackage.Urgent` (bool, default false); `Task SetUrgentAsync(Guid packageId, bool urgent, string actor)` on `SoftwareCatalog`.
  - `IReadOnlyList<AgentPackage> ApplySources(Guid clientAgentId, IReadOnlyList<AgentPackage> packages)` on `DistributionPointService`:
    - unchanged when: client below 1.26.0; client not in a branch with a DP; client is the DP itself; entry is an uninstall.
    - DP "working" = DP agent seen ≤ 30 min ago, `FailedPasses == 0`, thumbprint known, DP agent ≥ 1.26.0. Not working → unchanged (HQ).
    - working and DP holds the SHA-256 → `Sources = [dp source]`, the URL host = the DP's reported IP in the same subnet as the client's IP: `https://{ip}:{port}/sg-dp/content/{sha}`, ticket valid 6 h.
    - working, DP lacks it, package not urgent → entry **removed** from the list and recorded as waiting for that machine.
    - working, DP lacks it, package urgent → unchanged (HQ).
  - `IReadOnlyList<ResetKitInstaller> ApplySources(Guid clientAgentId, IReadOnlyList<ResetKitInstaller> installers)` — same rules, but always treated as urgent.
  - `IReadOnlyDictionary<string, IReadOnlyList<Guid>> Waiting()` (machine → package ids) for the software status view.

- [ ] **Step 1: Write the failing tests:** `Sources_DpHolds_GivesDpSource_WithSameSubnetHost`, `Sources_DpLacks_NotUrgent_Waits`, `Sources_DpLacks_Urgent_GivesHq`, `Sources_DpStale_GivesHq`, `Sources_DpFailing_GivesHq`, `Sources_ClientOutsideSubnets_GivesHq`, `Sources_OldClient_Unchanged`, `Sources_Uninstall_Unchanged`, `Sources_ClientIsDp_Unchanged`, `ResetKit_DpLacks_NeverWaits`, `Ticket_InSource_VerifiesForThatSha`.
- [ ] **Step 2: Run** `--filter DistributionPointSourcesTests` — Expected: build FAILS.
- [ ] **Step 3: Implement**, then call `ApplySources` in the `/api/agent/software` GET (after `ForComputerAsync`) and in the reset-kit manifest endpoint (`/api/agent/reset-kit/{jobId}`).
- [ ] **Step 4: Run** the filter, then the full suite — Expected: PASS, all green (`ResetJoinTests` unchanged).
- [ ] **Step 5: Commit** `"Distribution point: branch PCs download from it, wait unless urgent"`.

### Task 4: Endpoints, alerts and audit

**Files:**
- Modify: `src/ServerGuard.Software/SoftwareModule.cs` (endpoints), `src/ServerGuard.Api/Monitoring/MonitoringService.cs` (call `Evaluate`), `src/ServerGuard.Software/Distribution/DistributionPointService.cs` (`Evaluate`)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointServiceTests.cs` (alert tests)

**Interfaces:**
- Produces endpoints:
  - Admin (`Policies.ManageDomain`): `GET /api/distribution-points` → `Status()`; `PUT /api/distribution-points/{branchId}` with `DpRequest` (audit `branch.dp.set`); `DELETE /api/distribution-points/{branchId}` (audit `branch.dp.remove`); `POST /api/software/packages/{id}/urgent` `{ urgent: bool }` (audit `software.package.urgent`).
  - Agent (agent auth as `/api/agent/software`): `GET /api/agent/dp` → `DpAgentSettings` or 204; `GET /api/agent/dp/contents` → `DpContentItem[]` (403 unless DP); `GET /api/agent/dp/content/{sha256}` → file with `enableRangeProcessing: true` (403 unless DP, 404 unless the SHA-256 is on its wanted list); `POST /api/agent/dp/state` `DpStateReport`; `POST /api/agent/dp/fallback` `DpFallbackReport` (any agent).
  - `/api/software/status` shows state `waiting` for machines in `Waiting()`.
  - `void Evaluate(AlertService alerts)`: key `dp:{branchId}:off` Warning when the DP is not seen for 24 h; `dp:{branchId}:sync` Warning when `FailedPasses >= 3`; `dp:{branchId}:fit` Info when wanted bytes exceed the quota; each resolved when the condition clears; removing a DP resolves all three.
- [ ] **Step 1: Write the failing tests:** `Evaluate_Off24h_Raises_ThenResolves`, `Evaluate_ThreeFailedPasses_Raises`, `Evaluate_DoesNotFit_Info`, `Evaluate_Removed_ResolvesAll`.
- [ ] **Step 2: Run** the filter — Expected: FAIL.
- [ ] **Step 3: Implement** `Evaluate`, the endpoints and the `MonitoringService` call (next to the `ResetJoinService.Evaluate` call).
- [ ] **Step 4: Run** the filter and the full suite — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: endpoints, alerts and audit"`.

### Task 5: DP sync on the agent

**Files:**
- Create: `src/ServerGuard.Agent/Distribution/DpStore.cs`, `src/ServerGuard.Agent/Distribution/DpSync.cs`, `src/ServerGuard.Agent/Distribution/ThrottledCopy.cs`
- Modify: `src/ServerGuard.Agent/ServerClient.cs`
- Test: `tests/ServerGuard.Core.Tests/DistributionPointAgentTests.cs`

**Interfaces:**
- Consumes: Task 1 (`DpRules.PlanSync`, `InWindow`), Task 4 agent endpoints.
- Produces:
  - `ServerClient`: `GetDpSettingsAsync(id, secret, ct) : Task<DpAgentSettings?>` (204/404 → null), `GetDpContentsAsync`, `DownloadDpContentAsync(id, secret, sha, string target, long offset, Func<Stream, Stream, CancellationToken, Task> copy, ct)` (sends `Range: bytes={offset}-`, appends), `ReportDpStateAsync`, `ReportDpFallbackAsync`.
  - `interface IDpSource { Task DownloadAsync(string sha, string target, long offset, CancellationToken ct); }` (production: wraps `ServerClient` + `ThrottledCopy`).
  - `DpStore(string root)`: `Held() : IReadOnlyList<string>`, `ContentPath(sha)`, `PartialPath(sha)`, `BytesUsed()`, `Delete(sha)`, `Promote(sha) : bool` (hash the partial; match → move to content; mismatch → delete partial, return false).
  - `DpSync.RunPassAsync(DpStore store, IReadOnlyList<DpContentItem> wanted, long quotaBytes, Func<long> freeBytes, IDpSource source, Func<bool> stillInWindow, CancellationToken ct) : Task<DpStateReport>` — plan with `PlanSync` (floor 10 GB), delete, download in order (resume from the partial's length), stop cleanly when `stillInWindow()` turns false, `LastError` = first error message or null.
  - `ThrottledCopy.CopyAsync(Stream from, Stream to, int mbit, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken ct)` — token bucket, 0 = unlimited.
- [ ] **Step 1: Write the failing tests** (temp dir, fake `IDpSource` serving bytes from a dictionary): `Sync_DownloadsMissing_InOrder`, `Sync_ResumesPartial` (partial holds first half; fake asserts offset = half), `Sync_HashMismatch_DeletesPartial` (and LastError set, nothing in content), `Sync_DeletesUnwanted`, `Sync_StopsWhenWindowCloses`, `Sync_NeverPastQuota`, `ThrottledCopy_WaitsAtLimit` (fake delay records total ≥ expected for 20 Mbit and 5 MB), `ThrottledCopy_Zero_NoDelay`.
- [ ] **Step 2: Run** `--filter DistributionPointAgentTests` — Expected: build FAILS.
- [ ] **Step 3: Implement** the classes above.
- [ ] **Step 4: Run** the filter — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: agent sync from HQ, resumable and rate-limited"`.

### Task 6: DP file server on the agent

**Files:**
- Create: `src/ServerGuard.Agent/Distribution/DpRequestHandler.cs`, `src/ServerGuard.Agent/Distribution/DpServer.cs`
- Test: `tests/ServerGuard.Core.Tests/DistributionPointAgentTests.cs`

**Interfaces:**
- Consumes: Task 1 `DpTickets.Verify`, Task 5 `DpStore`.
- Produces:
  - `record DpResponse(int Status, string? File, long From, long? To)`
  - `DpRequestHandler.Decide(string path, string? ticket, string? range, string ticketKey, DpStore store, DateTimeOffset now) : DpResponse` — path must be `/sg-dp/content/{64 hex}` else 404; bad ticket 403; not held 404; `Range: bytes=a-` / `a-b` → 206 with bounds; bad range 416; else 200.
  - `DpServer(Func<DpAgentSettings> settings, DpStore store, TimeProvider clock)` with `Start(string prefix)`, `Stop()`, `IsRunning`; at most 4 concurrent transfers, the 5th gets 503 at once; each response streams the file with `Content-Length`/`Content-Range`.
- [ ] **Step 1: Write the failing tests:** `Handler_BadPath_404`, `Handler_BadTicket_403`, `Handler_NotHeld_404`, `Handler_Range_206`, `Handler_BadRange_416`, `Handler_Ok_200`, and `Server_FifthConcurrent_Gets503` on `http://localhost:{free port}/sg-dp/` (plain HTTP in the test; `localhost` prefixes need no admin).
- [ ] **Step 2: Run** — Expected: build FAILS.
- [ ] **Step 3: Implement** both classes.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: agent serves content with tickets"`.

### Task 7: DP role on Windows (certificate, binding, firewall, worker)

**Files:**
- Create: `src/ServerGuard.Agent/Distribution/DpHost.cs`, `src/ServerGuard.Agent/Distribution/DistributionPointManager.cs`
- Modify: `src/ServerGuard.Agent/AgentWorker.cs` (one `_dp.Tick(...)` line next to the other managers)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointAgentTests.cs`

**Interfaces:**
- Consumes: Tasks 5–6.
- Produces:
  - `DpHost` (Windows): `EnsureCertificate() : string thumbprint` (self-signed RSA 2048, CN `ServerGuard DP {machine}`, 5 years, LocalMachine\My, reused if present); `static string BindArgs(int port, string thumbprint)` → `http add sslcert ipport=0.0.0.0:{port} certhash={thumb} appid={{fixed GUID}}`; `static string FirewallArgs(int port, IReadOnlyList<string> subnets)` → `advfirewall firewall add rule name="ServerGuard DP" dir=in action=allow protocol=TCP localport={port} remoteip={comma list}`; `Remove(int port)` deletes binding, rule, certificate.
  - `DistributionPointManager.Tick(client, id, secret, ct)` — every 5 min in the background: get settings; null and was DP → stop server, `DpHost.Remove`, delete `{drive}\ServerGuard-DP`; else ensure cert/binding/firewall (re-done when port or subnets change), keep `DpServer` running, run one `DpSync` pass when `InWindow`, report state (with thumbprint) every tick.
  - Folder ACL on `{drive}\ServerGuard-DP`: SYSTEM + Administrators only, no inheritance (same icacls call as `UserFolderCopy`).
- [ ] **Step 1: Write the failing tests:** `BindArgs_Shape`, `FirewallArgs_LimitsToSubnets`, `Manager_SettingsGone_RemovesRole` (with a fake `IDpHost` interface extracted for the test: `EnsureCertificate`, `Apply(port, subnets, thumb)`, `Remove(port)`).
- [ ] **Step 2: Run** — Expected: build FAILS.
- [ ] **Step 3: Implement**; wire into `AgentWorker`.
- [ ] **Step 4: Run** the filter and full suite — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: role setup on the DP PC"`.

### Task 8: Branch PCs download through sources

**Files:**
- Create: `src/ServerGuard.Agent/Distribution/SourceDownloader.cs`
- Modify: `src/ServerGuard.Agent/Software/PackageInstaller.cs`, `src/ServerGuard.Agent/ResetJoin/WindowsResetSystem.cs`
- Test: `tests/ServerGuard.Core.Tests/DistributionPointAgentTests.cs`

**Interfaces:**
- Consumes: Task 1 `PackageSource`, `DpRules.BusyDelay`; `ServerClient.DownloadPackageAsync`, `ReportDpFallbackAsync`.
- Produces:
  - `enum SourceOutcome { Dp, Hq, Busy }`
  - `SourceDownloader(HttpMessageHandler? dpHandler = null)`: `Task<SourceOutcome> DownloadAsync(IReadOnlyList<PackageSource>? sources, string sha256, string target, Func<CancellationToken, Task> hq, Func<DpFallbackReport, Task> reportFallback, CancellationToken ct)`:
    - no sources → `hq`, returns `Hq`;
    - each source: HttpClient with 5 s connect timeout, certificate accepted only if its thumbprint equals `Thumbprint`; 503 → returns `Busy` (nothing downloaded, no HQ); 200 → file then SHA-256 check; any other failure (connect, 403, 404, cert, hash) → `reportFallback(reason)` then `hq`, returns `Hq`.
  - `PackageInstaller`: on `Busy` the package is skipped this tick and its next try is held back by `DpRules.BusyDelay(attempt)`; the existing SHA-256 check after download stays.
  - `WindowsResetSystem` staging uses the same downloader for kit installers (`Busy` → wait `BusyDelay` and retry, up to 30 min total, then HQ).
- [ ] **Step 1: Write the failing tests** (fake handler): `Download_NoSources_UsesHq`, `Download_Dp200_HashOk_NoHq`, `Download_DpHashBad_FallsBackToHq_Reports`, `Download_Dp403_FallsBackToHq`, `Download_DpConnectFails_FallsBackToHq`, `Download_Dp503_Busy_NoHq`, `Download_WrongThumbprint_FallsBackToHq` (validate the thumbprint check through a static `ThumbprintMatches(X509Certificate2?, string)` helper).
- [ ] **Step 2: Run** — Expected: build FAILS.
- [ ] **Step 3: Implement** and use it in both callers.
- [ ] **Step 4: Run** the filter and the full suite (incl. `ResetJoinAgentTests`) — Expected: PASS.
- [ ] **Step 5: Commit** `"Distribution point: branch PCs download from it with HQ fallback"`.

### Task 9: Web

**Files:**
- Create: `web/src/pages/distribution/DistributionPoint.tsx` (`DpSection` for the branch dialog/card, `DpDialog`)
- Modify: `web/src/api.ts`, `web/src/i18n.ts` (`dp.*` en + ar), `web/src/pages/JoinDevices.tsx` (DP section on each branch card + set/remove), `web/src/pages/SoftwareCenter.tsx` (Urgent switch per package; `waiting` state chip)

**Interfaces:**
- Consumes: Task 4 endpoints and `DpStatusView`.
- Produces: on each branch card a "Distribution point" row: device, status chip (Synced / Syncing x of y / Off / Error / Doesn't fit), space used of quota, last sync, fallbacks in 7 days, waiting count; "Set distribution point" opens `DpDialog` (device picker limited to the branch's agents ≥ 1.26.0 with a subnet IP; drive picker from the device's disks; quota, window, speed, port with the defaults); Remove with confirm. Disabled with a hint when the branch has no subnets.
- [ ] **Step 1: Implement** the components and strings.
- [ ] **Step 2: Run** from `web/`: `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js .`, `node node_modules/vite/bin/vite.js build` — Expected: 0 errors, 0 lint problems, build ok.
- [ ] **Step 3: Preview** in serverguard-http (port 5180) in Arabic RTL and English LTR: back up `artifacts/dev-data`, check the branch card, the dialog, the Urgent switch; restore `artifacts/dev-data` and compare hashes — Expected: hashes match.
- [ ] **Step 4: Commit** `"Distribution point: web"`.

### Task 10: Docs and full check

**Files:**
- Modify: `deploy/INSTALL.md` (new section "نقطة توزيع للفرع (الإصدار الجاي، agent 1.26.0)" before the reset-and-join section)

- [ ] **Step 1: Write** the section: what it is, how to set it, the defaults, wait-unless-urgent, the firewall rule and port, a lab checklist (VM DP + VM client on one subnet: sync window, a package served from the DP, DP off → client uses HQ, non-urgent package waits, urgent goes at once, 5 parallel downloads → busy).
- [ ] **Step 2: Run** `dotnet build -c Release` and `dotnet test` — Expected: 0 warnings, 0 errors, all tests green.
- [ ] **Step 3: Commit** `"Distribution point: install notes"`.
