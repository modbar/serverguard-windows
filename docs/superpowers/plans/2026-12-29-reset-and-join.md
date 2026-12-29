# Reset and join Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A SuperAdmin resets Windows on C: only of a PC running the agent, from its device page; the PC copies user folders to a data drive first and comes back by itself with ZeroTier, AnyDesk, the agent, and a domain join.

**Architecture:** Server: a `ResetJoinService` (jobs, one-time join tokens, reserved names, kit manifest, "not back" alert) next to `JoinService`, which accepts tokens as keys. Agent: a `ResetJoin` folder with pure generators (checks parsing, unattend/ResetConfig/scripts, copy plan) and one runner that stages the kit in `C:\Recovery\OEM` and starts `MDM_RemoteWipe.doWipeMethod`. First boot is a PowerShell script from the kit. Web: a dialog and a status card on the device page, a Reset kit card on Join devices.

**Tech Stack:** .NET 10 minimal APIs, xUnit (`tests/ServerGuard.Core.Tests`), React + MUI + react-query (`web/`), PowerShell 5.1 on the PC.

**Spec:** `docs/superpowers/specs/2026-12-29-reset-and-join-design.md`

## Global Constraints

- Real company data never in code, tests or docs: domain `contoso.local`, addresses `10.147.17.x`, ZeroTier IDs made up (`a1b2c3d4e5f60708`).
- Command types are fixed verbs (`AgentCommandTypes`); the agent never runs a script the server sends. Every PowerShell script the agent runs is a constant or generated from typed values in the agent, never from server text inserted unescaped.
- `reset-and-join` and `retry-join` are refused by the generic `POST /api/agents/{id}/commands` endpoint; only the dedicated endpoints (Policy `ManageDomain` = SuperAdmin) queue them.
- Minimum agent version for both commands: `1.25.0` (`AgentFeatures.MinResetJoin`). Do not bump `Directory.Build.props` (no release in this work).
- Token: prefix `sgjt_`, 32 random bytes base64url, stored as SHA-256 hash plus `SecretBox`-protected copy (the kit endpoint hands it to the agent); valid 7 days; dies on successful join completion, expiry or job cancel.
- Copy target folder: `<drive>\Before-Reset\<yyyy-MM-dd-HHmm>\<user>\{Desktop,Documents,Downloads}`.
- Kit folder `C:\Recovery\OEM\ServerGuard`, ACL SYSTEM + Administrators only; `C:\Recovery\OEM\ResetConfig.xml` must not pre-exist.
- Local setup account `SGSetup`: random 24-char password generated on the PC, never sent anywhere; disabled after a successful join.
- "Not back" alert after 3 hours in Resetting/Joining; agent-stopped alerts suppressed during that window via `AgentRegistry.SetQuiet(id, 240, "reset-and-join")`.
- Every user-visible string in Arabic and English (`web/src/i18n.ts`); check RTL and LTR.
- Build with 0 warnings; `dotnet test` green; web: `node node_modules/typescript/bin/tsc -b`, eslint, vite build run from `web/` by path (the `&` in the folder breaks npx).
- Do not commit unless the user asks.

## Review Focus

- PC with only C: (no data drive) and the extra confirmation not given → agent refuses before touching anything (test in Task 5).
- D: is removable/CD/BitLocker-locked, E: is a usable fixed NTFS drive → E: is chosen; none usable → no target (test in Task 5).
- Token used by a different branch's PC, after cancel, after expiry, or after a successful completion → denied; retries before completion → same name (tests in Task 3).
- User folder redirected onto D: already, or profile with a `'` / space / Arabic name → not copied twice, paths quoted correctly in robocopy args (tests in Task 6).
- Second `reset-and-join` while a job is open for the same agent → 409 with reason, no second token (test in Task 2).

---

### Task 1: Contracts

**Files:**
- Create: `src/ServerGuard.Core/Join/ResetJoinModels.cs`
- Modify: `src/ServerGuard.Core/Agents/AgentContracts.cs` (new types in `AgentCommandTypes` + `All`, `AgentFeatures.MinResetJoin`)
- Test: `tests/ServerGuard.Core.Tests/ResetJoinTests.cs`

**Interfaces — Produces:**
- `AgentCommandTypes.ResetAndJoin = "reset-and-join"`, `AgentCommandTypes.RetryJoin = "retry-join"`; argument = job id (`Guid` "N" format), for ResetAndJoin optionally suffixed `|no-data-drive-ok`.
- `AgentFeatures.MinResetJoin = "1.25.0"`; `Supports` returns false for these types below it.
- `static class ResetJobStates { Requested, Checking, CopyingFiles, StagingKit, Resetting, AgentBack, Joining, Completed, Failed, Cancelled }` (string consts, kebab-case values) with `bool IsOpen(string state)`.
- `record ResetStartRequest(Guid BranchId, string ConfirmName, bool NoDataDriveOk)`
- `record ResetStepReport(Guid JobId, string State, bool Ok, string? Detail)`
- `record ResetKitInstaller(string Role /* "anydesk"|"zerotier" */, Guid PackageId, string FileName, string Sha256, string Kind, string InstallArgs)`
- `record ResetKitManifest(Guid JobId, string ComputerName, bool KeepName, string ServerUrl, string? Thumbprint, string JoinToken, string EnrollmentKey, string? ZeroTierNetworkId, IReadOnlyList<ResetKitInstaller> Installers)`
- `static class JoinTokens { const string Prefix = "sgjt_"; static bool IsToken(string? key); static string New(); static string Hash(string token); }`
- `record ResetKitSettings(Guid? AnyDeskPackageId, Guid? ZeroTierPackageId)`

- [ ] **Step 1: Write failing tests** `Reset_commands_need_agent_1_25` (`Supports("1.24.0", ResetAndJoin)` false, `Supports("1.25.0", ...)` true, `All` contains both), `Join_tokens_are_recognised_and_hashed` (`New()` starts with `sgjt_`, length ≥ 45, `IsToken("ABCD-EFGH")` false, `Hash` deterministic and ≠ token), `Open_states` (`IsOpen("resetting")` true, `IsOpen("completed")` false).
- [ ] **Step 2:** `dotnet test --filter ResetJoin` → FAIL (types missing).
- [ ] **Step 3:** Implement the types above.
- [ ] **Step 4:** Tests pass.

### Task 2: Jobs, tokens and reserved names (server)

**Files:**
- Create: `src/ServerGuard.Infrastructure/Join/ResetJoinService.cs`
- Modify: `src/ServerGuard.Infrastructure/Join/JoinService.cs` (add `ReserveNameAsync`, `ProvisionReservedAsync` hook used in Task 3)
- Test: `tests/ServerGuard.Core.Tests/ResetJoinTests.cs`

**Interfaces — Consumes:** Task 1 types; `AgentRegistry` (`Get`, `Queue`, `SetQuiet`, `EnrollmentKey`), `JoinService.Branches()`, `SecretBox`, `SoftwareCatalog` (package lookup by id), `TimeProvider`.
**Produces:**
- `class ResetJob { Guid Id; Guid AgentId; string OldName; Guid BranchId; string NewName; bool KeepName; string State; List<ResetStep> Steps; string RequestedBy; DateTimeOffset RequestedUtc; DateTimeOffset? ResettingUtc; DateTimeOffset? DoneUtc; string TokenHash; string ProtectedToken; DateTimeOffset TokenExpiresUtc; DateTimeOffset? TokenUsedUtc; Guid? JoinRequestId }`, `record ResetStep(string State, bool Ok, string? Detail, DateTimeOffset At)`; stored in `join/reset-jobs.json` (keep last 500).
- `record ResetJobView(Guid Id, Guid AgentId, string OldName, string NewName, string Branch, bool KeepName, string State, IReadOnlyList<ResetStep> Steps, string RequestedBy, DateTimeOffset RequestedUtc, DateTimeOffset? DoneUtc)`
- `Task<ResetJobView> StartAsync(Guid agentId, ResetStartRequest req, string actor, CancellationToken ct)` — throws `ArgumentException` (unknown branch; name mismatch, case-insensitive against `MachineName`; server OS: `Last.Os` contains "Server"; kit not configured: no AnyDesk package, or branch uses ZeroTier and no ZeroTier package; agent below 1.25.0), `InvalidOperationException` when a job is open for the agent (→ 409). KeepName = `Last.Domain` equals the domain DNS root (case-insensitive); then NewName = OldName, else `NewName = await join.ReserveNameAsync(branchId, ct)`. Queues `ResetAndJoin` with argument `"{jobId:N}"` + `"|no-data-drive-ok"` when requested.
- `bool Cancel(Guid jobId, string actor)` — only before `Resetting`; kills the token.
- `ResetKitManifest Kit(Guid agentId, Guid jobId, string serverUrl, string? thumbprint)` — only for the job's agent and an open job; ZeroTier network chosen by Task 3's `JoinService.ResetZeroTierNetwork(branchId, currentNetworkId)`.
- `void Report(Guid agentId, ResetStepReport r)` — appends a step; state moves only forward (ignore reports for other agents or closed jobs); `Resetting` sets `ResettingUtc` and calls `SetQuiet(agentId, 240, "reset-and-join")`; `Ok=false` → `Failed` (token killed) unless state is `Joining` (retry allowed).
- `ResetJob? JobForToken(string token)` (hash compare, open, unexpired, unused).
- `void OnJoinProvisioned(Guid jobId, Guid joinRequestId)` → `Joining`; `void OnJoinCompleted(Guid jobId, bool success)` → success: `TokenUsedUtc` set; failure: stays `Joining`.
- `void Evaluate(ISet<string> active, AlertService alerts)` — Completed when an agent with `MachineName == NewName` reported after `ResettingUtc` with `Domain` set and the job has `TokenUsedUtc`; raises `reset-not-back:{jobId}` (Warning, "devices") when `now - ResettingUtc > 3h` and not Completed; adds the key to `active`.
- `IReadOnlyList<ResetJobView> Jobs(Guid? agentId = null)`; `ResetKitSettings Settings()`, `ResetKitSettings SaveSettings(ResetKitSettings s)` (`join/reset-kit.json`; package ids must exist in the catalog and be `Ready`).
- `JoinService.ReserveNameAsync(Guid branchId, CancellationToken ct) : Task<string>` — same `JoinNaming.Next` + `NextNumber` advance as `RequestAsync`, under `_gate`.

- [ ] **Step 1: Failing tests** (use a `FakeTimeProvider`-style clock as existing tests do):
  - `Start_refuses_wrong_confirmation_servers_and_old_agents`
  - `Start_keeps_the_name_of_a_domain_member` (agent `Last.Domain = "contoso.local"` → `NewName == OldName`, branch `NextNumber` unchanged)
  - `Start_reserves_the_branch_next_name_for_a_workgroup_pc` (prefix `BR1`, no AD computers → `BR1-PC-0001`, `NextNumber` = 2)
  - `Second_start_while_open_is_refused` (`InvalidOperationException`)
  - `Kit_is_only_for_the_job_agent`
  - `Report_moves_forward_only_and_quiets_alerts_when_resetting`
  - `Not_back_after_3_hours_raises_one_alert` (advance clock 3h01m)
  - `Cancel_only_before_resetting_and_kills_the_token`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement `ResetJoinService` and `ReserveNameAsync`; register `ResetJoinService` as singleton where `JoinService` is registered.
- [ ] **Step 4:** Tests pass.

### Task 3: Tokens in the join flow

**Files:**
- Modify: `src/ServerGuard.Infrastructure/Join/JoinService.cs` (`FindByKey`, `RequestAsync`, `CompleteAsync`), `src/ServerGuard.Api/Endpoints/JoinEndpoints.cs`
- Test: `tests/ServerGuard.Core.Tests/ResetJoinTests.cs`

**Interfaces — Consumes:** `ResetJoinService.JobForToken`, `OnJoinProvisioned`, `OnJoinCompleted`.
**Produces:**
- `JoinService` gets an optional `ResetJoinService? resets` (setter or constructor param with default null, so existing test constructors still compile).
- `RequestAsync` with a token: branch = job's branch; name = job's `NewName`; `reuse: true` when KeepName (no OU move: pass `ouDn: null`) or when a previous Provisioned record exists for the same job; `NextNumber` not advanced (already reserved). Records `JoinRequestId` via `OnJoinProvisioned`.
- `CompleteAsync` with a token: record must belong to the job; calls `OnJoinCompleted`.
- `string? ResetZeroTierNetwork(Guid branchId, string? currentNetworkId)` — current network if it is in the branch's list (empty list = all networks); else the first branch network not `Full`; null when the branch is not ZeroTier and the PC had none.

- [ ] **Step 1: Failing tests:** `Token_join_gets_the_reserved_name_without_advancing`, `Token_join_of_a_domain_member_reuses_its_account` (FakeProvisioner records `reuse == true`, `ouDn == null`), `Token_retries_get_the_same_name_until_success`, `Token_denied_after_success_cancel_or_expiry`, `Reset_network_prefers_the_current_one`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass, existing `JoinTests` still green.

### Task 4: Endpoints and monitoring hook

**Files:**
- Create: `src/ServerGuard.Api/Endpoints/ResetJoinEndpoints.cs`
- Modify: `src/ServerGuard.Api/Endpoints/MonitoringEndpoints.cs` (refuse the two types in generic commands), the endpoint registration in `Program.cs`, `src/ServerGuard.Api/Monitoring/MonitoringService.cs` (call `resets.Evaluate(active, alerts)`; add `"reset-not-back:"` to the resolvable prefixes at line ~161)
- Modify: `src/ServerGuard.Agent/ServerClient.cs` (client calls below)

**Produces (all admin routes `RequireAuthorization(Policies.ManageDomain)`, audited with `EndpointHelpers.Audited`):**
- `POST /api/agents/{id}/reset-and-join` body `ResetStartRequest` → 200 `ResetJobView` | 400 `{error}` | 409 `{error}`
- `POST /api/agents/{id}/retry-join` → queues `RetryJoin` for the open job in `Joining`/`AgentBack`; 400 otherwise
- `POST /api/reset-jobs/{jobId}/cancel`; `GET /api/reset-jobs?agentId=`; `GET/PUT /api/join/reset-kit` (`ResetKitSettings`)
- Agent (same auth as other `/api/agent/*` calls): `GET /api/agent/reset-kit/{jobId}` → `ResetKitManifest`; `POST /api/agent/reset-step` body `ResetStepReport`. Installer files come from the existing `/api/agent/software` package download.
- `ServerClient.GetResetKitAsync(Guid agentId, string secret, Guid jobId, CancellationToken ct) : Task<ResetKitManifest>`, `ReportResetStepAsync(Guid agentId, string secret, ResetStepReport r, CancellationToken ct) : Task`

- [ ] **Step 1:** Failing test `Generic_command_endpoint_refuses_reset_types` at the level the existing endpoint tests use (if endpoints are not tested directly, put the refusal in a static `ResetJoinRules.AllowedOnGenericEndpoint(string type)` and test that).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** `dotnet build` 0 warnings, tests pass.

### Task 5: Agent checks and drive choice (pure)

**Files:**
- Create: `src/ServerGuard.Agent/ResetJoin/ResetChecks.cs`
- Test: `tests/ServerGuard.Core.Tests/ResetJoinAgentTests.cs`

**Produces:**
- `record VolumeInfo(string Letter, string DriveType /* "Fixed"|"Removable"|"CDRom"|... */, string FileSystem, bool Locked, long FreeBytes, bool IsOs)`
- `static string? ChooseDataDrive(IReadOnlyList<VolumeInfo> vols, long needBytes)` — D: first if Fixed, NTFS, unlocked, not OS, `FreeBytes >= needBytes + 1 GiB`; else first other such volume by letter; else null.
- `static bool WinReEnabled(string reagentcOutput)` — true when a line matches `Windows RE status:\s+Enabled` (English) — the agent runs `reagentc /info` with `chcp 437`-independent parsing: also accept the status by checking `Windows RE location` has a non-empty path; document this.
- `static string? EditionProblem(string editionId)` — null for `Professional*`, `Enterprise*`, `Education*`; message otherwise.
- `static IReadOnlyList<string> Problems(ResetFacts f)` with `record ResetFacts(bool IsServer, string EditionId, bool WinRe, bool MdmWipeClass, bool ResetConfigExists, string? DataDrive, bool NoDataDriveOk, bool HasSecondFixedDrive, IReadOnlyList<string> UnescrowedBitLockerDrives, bool WiredUp, int WifiProfilesWithKey, long CFreeBytes, long KitBytes)` — every failing rule gives one English line (server shows it; Arabic in web from codes is not needed: show as-is).

- [ ] **Step 1: Failing tests:** `D_is_chosen_when_usable`, `E_is_chosen_when_D_is_removable_or_locked`, `No_target_when_nothing_has_room`, `Only_C_needs_the_extra_confirmation` (`DataDrive == null, HasSecondFixedDrive == false, NoDataDriveOk == false` → problem; with `true` → no problem), `Home_and_server_are_refused`, `No_network_after_reset_is_refused` (`WiredUp false`, `WifiProfilesWithKey 0`), `Existing_ResetConfig_is_refused`, `WinRe_status_parsing`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.

### Task 6: Copy plan for user folders (pure + runner)

**Files:**
- Create: `src/ServerGuard.Agent/ResetJoin/UserFolderCopy.cs`
- Test: `tests/ServerGuard.Core.Tests/ResetJoinAgentTests.cs`

**Produces:**
- `record CopyItem(string User, string Folder /* Desktop|Documents|Downloads */, string Source, string Target)`
- `static IReadOnlyList<CopyItem> Plan(IReadOnlyList<(string User, IReadOnlyDictionary<string,string> Folders)> profiles, string dataDrive, DateTimeOffset now)` — skips sources already on `dataDrive`, skips profiles `Default`, `Public`, `defaultuser*`, and SIDs `S-1-5-18/19/20`; target `"{dataDrive}\Before-Reset\{now:yyyy-MM-dd-HHmm}\{User}\{Folder}"`.
- `static IReadOnlyList<string> RobocopyArgs(CopyItem i)` → `[source, target, "/E", "/R:1", "/W:1", "/XJ", "/COPY:DAT", "/XA:O", "/NP", "/NFL", "/NDL"]` (`/XA:O` skips offline/cloud-only files).
- `static bool RobocopyOk(int exitCode) => exitCode < 8`.
- `Task<(bool Ok, string Summary)> RunAsync(IReadOnlyList<CopyItem> items, CancellationToken ct)` — reads real folders from each loaded/unloaded profile's `User Shell Folders` (load hive with `reg load` for signed-out users, unload in `finally`); stops at the first failure.

- [ ] **Step 1: Failing tests:** `Folders_go_under_Before_Reset_with_timestamp`, `Folders_already_on_the_data_drive_are_skipped`, `System_profiles_are_skipped`, `Arabic_and_spaced_names_stay_single_arguments`, `Robocopy_8_and_above_is_failure`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.

### Task 7: Kit files (pure generators)

**Files:**
- Create: `src/ServerGuard.Agent/ResetJoin/ResetKitFiles.cs`, `src/ServerGuard.Agent/ResetJoin/first-boot.ps1` and `after-image.cmd` as embedded resources
- Modify: `src/ServerGuard.Agent/ServerGuard.Agent.csproj` (EmbeddedResource)
- Test: `tests/ServerGuard.Core.Tests/ResetJoinAgentTests.cs`

**Produces:**
- `static string ResetConfigXml()` — `<Reset><Run Phase="BasicReset_AfterImageApply"><Path>ServerGuard\after-image.cmd</Path><Duration>5</Duration></Run><Run Phase="FactoryReset_AfterImageApply">…same…</Run></Reset>` (paths relative to `C:\Recovery\OEM`, as Microsoft documents).
- `static string UnattendXml(string computerName, string inputLocale, string systemLocale, string uiLanguage, string userLocale, string timeZone, string setupPassword)` — specialize pass sets `ComputerName`; oobeSystem pass: `InternationalCore`, `OOBE` (`HideEULAPage`, `HideOEMRegistrationScreen`, `HideOnlineAccountScreens`, `HideWirelessSetupInOOBE` all true, `ProtectYourPC` 3), `UserAccounts/LocalAccounts` one `SGSetup` in `Administrators` with the password (`PlainText` false, base64 of password + "Password" as unattend requires), `TimeZone`. All values XML-escaped (build with `XDocument`).
- `static string SetupCompleteCmd()` — runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SystemDrive%\Recovery\OEM\ServerGuard\first-boot.ps1"`.
- `after-image.cmd`: copies `unattend.xml` to `%TARGETOS%\Panther\unattend.xml`, `SetupComplete.cmd` to `%TARGETOS%\Setup\Scripts\`, ZeroTier identity to `%TARGETOSDRIVE%\ProgramData\ZeroTier\One\`, AnyDesk confs to `%TARGETOSDRIVE%\ProgramData\AnyDesk\`; logs to `%TARGETOSDRIVE%\Recovery\OEM\ServerGuard\after-image.log`.
- `first-boot.ps1` reads `manifest.json` next to it; steps in spec order (Wi-Fi import → wait network 10 min → ZeroTier install + join → AnyDesk install → agent `install --server --key --thumbprint` → `ServerGuard.Join.exe --server --key <token> [--thumbprint] [--zerotier] --no-agent --no-reboot --quiet` → disable `SGSetup` → remove kit + `ResetConfig.xml` → `shutdown /r /t 30`); 3 tries 1 minute apart per step; log `C:\Windows\Temp\ServerGuard-first-boot.log`; on join failure leaves the kit in place and exits 1.
- `static string RetryJoinArgs(ResetKitManifest m)` → the join tool argument list used by both first-boot (written into `manifest.json`) and `RetryJoin`.

- [ ] **Step 1: Failing tests:** `ResetConfig_runs_our_script_in_both_reset_phases` (parse XML, two `Run` elements, Path `ServerGuard\after-image.cmd`), `Unattend_escapes_values_and_hides_setup_pages` (computer name `BR1-PC-0001`, a password containing `<&"` round-trips, the four Hide* are `true`), `Unattend_has_no_autologon`, `First_boot_script_is_embedded_and_mentions_every_step` (resource present; contains `zerotier-cli`, `AnyDesk`, `--no-agent`, `Disable-LocalUser`), `Join_args_use_the_token_as_key`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS.

### Task 8: Runner and agent wiring

**Files:**
- Create: `src/ServerGuard.Agent/ResetJoin/ResetJoinRunner.cs`
- Modify: `src/ServerGuard.Agent/AgentWorker.cs` (run `ResetAndJoin` and `RetryJoin` in the background like `RepairSystem`), `src/ServerGuard.Agent/Probes.cs` only if dispatch lives there
- Test: `tests/ServerGuard.Core.Tests/ResetJoinAgentTests.cs`

**Interfaces — Consumes:** Tasks 4–7.
**Produces:** `ResetJoinRunner.RunAsync(ServerClient c, Guid agentId, string secret, AgentCommand cmd, CancellationToken ct) : Task<CommandResult>` and `RetryJoinAsync(...)`. Order: report `checking` → gather `ResetFacts` (CIM `Win32_OperatingSystem.ProductType`, registry `EditionID`, `reagentc /info`, `Get-CimClass -Namespace root\cimv2\mdm\dmmap -ClassName MDM_RemoteWipe`, `Get-Volume`, BitLocker state from the existing `BitLockerManager`, escrow first if needed, `netsh wlan show profiles`) → problems ⇒ report failed, stop → `copying-files` → `staging-kit` (download manifest, installers + `ServerGuard.Join.exe` + `ServerGuard.Agent.exe`, verify SHA-256 and `Get-AuthenticodeSignature` Valid; export Wi-Fi profiles `key=clear`; copy ZeroTier identity and AnyDesk confs; write all Task 7 files; set ACL) → report `resetting` → wait 30 s → invoke `doWipeMethod` via `Invoke-CimMethod` on the `MDM_RemoteWipe` instance (`ParentID='./Vendor/MSFT'`, `InstanceID='RemoteWipe'`). Any failure after staging and before the wipe removes the kit and `ResetConfig.xml`.
- A seam `IResetSystem` (facts, copy, download, wipe) so the order is unit-tested with a fake.

- [ ] **Step 1: Failing tests:** `Problems_stop_before_any_change` (fake reports problems → no copy, no wipe, report `failed`), `Copy_failure_stops_before_staging`, `Staging_failure_cleans_up_and_never_wipes`, `Happy_path_reports_states_in_order_then_wipes`.
- [ ] **Step 2:** FAIL. **Step 3:** Implement. **Step 4:** PASS; `dotnet build` 0 warnings.

### Task 9: Web

**Files:**
- Create: `web/src/pages/agents/ResetJoinDialog.tsx`, `web/src/pages/agents/ResetJobCard.tsx`, `web/src/pages/join/ResetKitCard.tsx`
- Modify: `web/src/pages/Agents.tsx` (actions menu item for SuperAdmin, hidden when the OS contains "Server"; card while a job is open), `web/src/pages/JoinDevices.tsx` (Reset kit card + recent jobs table), `web/src/i18n.ts` (ar + en)

**Produces:** dialog with branch select (default: the branch whose subnets contain the agent's IP), the data drive found (from the agent's `Disks`), explanation list (C: only; folders copied to `<drive>\Before-Reset`; AnyDesk, ZeroTier, join; PC name after reset), the extra checkbox when no data drive, a text field that must equal the machine name to enable the red button; error text from the API shown as-is. Status card: steps with time, Cancel until `resetting`, Retry join in `agent-back`/`joining`. Reset kit card: two package selects from the Software catalog, preselected by name match `AnyDesk` / `ZeroTier`.

- [ ] **Step 1:** Implement.
- [ ] **Step 2:** From `web/`: `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js .`, `node node_modules/vite/bin/vite.js build` → all clean.
- [ ] **Step 3:** Preview in `serverguard-http` (port 5180) in Arabic RTL and English LTR, with `artifacts/dev-data` backed up first and restored after with a hash compare.

### Task 10: Docs and the lab check

**Files:**
- Modify: `deploy/INSTALL.md` (new section "Reset and join": what it does, kit setup, what to expect, recovery if a PC does not come back, the BitLocker note, AnyDesk license note)

- [ ] **Step 1:** Write the section.
- [ ] **Step 2:** Write the lab checklist in the same section (VM with C: and D:, agent 1.25.0 dev build): data on D: survives; `after-image.log` exists in the kit folder; PC comes back named, joined, with ZeroTier/AnyDesk; a domain-member VM keeps its name. This test is run by the user or in the lab, never on the user's own PC; report that it was not run here.
- [ ] **Step 3:** Full `dotnet build` (0 warnings) and `dotnet test` green.
