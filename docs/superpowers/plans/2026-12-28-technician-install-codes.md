# Technician Install Codes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A technician right-clicks an `.exe`/`.msi` on a domain PC, types a one-time code from the ServerGuard
Telegram bot, and the agent runs that file elevated; a Defender detection can be overridden only by a SuperAdmin
with a second Telegram PIN.

**Architecture:** The server issues and checks codes in memory (`InstallCodeService`, ServerGuard.Software); Telegram
`/install <device>` and a web button both call it. The agent (SYSTEM) gets a named pipe and an `install-ui` mode of
its own exe (WinForms dialog, launched by an Explorer verb the agent registers); the agent stages a copy, hashes,
scans, redeems the code with the server and starts the copy as SYSTEM in the technician's session.

**Tech Stack:** .NET 10, minimal APIs, xUnit, WinForms (agent `install-ui` mode), Win32 token APIs, React + MUI +
i18next.

**Spec:** `docs/superpowers/specs/2026-12-28-technician-install-codes-design.md`

## Global Constraints

- .NET 10; `dotnet build ServerGuard.slnx` with 0 warnings; `dotnet test` green.
- From `web/`: `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js src`,
  `node node_modules/vite/bin/vite.js build` clean (npx breaks on the `&` in the path).
- No real company data in code, tests or docs: contoso, PC-12, SRV-01, DC01, 10.147.17.x.
- No downloads; Defender (`MpCmdRun.exe`, `Add-MpPreference`) and Authenticode come with Windows.
- Every new user-facing string in Arabic and English (bot replies: both in one message, like existing replies).
- Code: 6 digits, one device, 15 minutes, several installs, a new code for the device kills the old one.
- 5 wrong codes on a device → its code is cancelled and redeems for it refused for 15 minutes.
- At most 10 codes per technician per hour.
- Override PIN: 6 digits, 5 minutes, bound to device + SHA-256, single use, owner must be SuperAdmin.
- Who may get a code: Workstation → SuperAdmin, Helpdesk, DirectoryOperator; Server → SuperAdmin; DC → nobody.
- Roles from Telegram must be ≤ 7 days old (same rule as threat buttons).
- Real-time protection is never turned off; exclusions are only the staged folder + the installer process, removed
  when the installer exits, after 2 hours, or at agent start if left over.
- Do not commit, push or release unless the user asks (overrides the commit steps below: stage nothing, leave the
  work in the tree; the "Commit" steps become "checkpoint: build + tests green").
- Other sessions may edit this folder: touch only this feature's files.

## Rulings made while planning

- Codes are kept **in memory only** (hashed), not in a JSON file: a server restart cancels all codes, which is safe;
  the spec's reason for a store (keep codes out of a file in clear) is met by never writing them.
- The helper is **the agent exe itself** in an `install-ui` mode, not a second program: the agent already reaches every
  PC and updates itself, so nothing new must be rolled out or packaged. Cost: the agent targets `net10.0-windows`
  with WinForms, so `tests/ServerGuard.Core.Tests` moves to `net10.0-windows` too, and the agent exe grows.
- The optional "unsigned file" alert is dropped (YAGNI); unsigned is shown in the dialog and audited.
- A device whose OS is unknown counts as a Server; if the DC list cannot be read, every Server counts as a DC.

## Review Focus

1. A code issued for PC-12 typed on PC-13 → refused `wrong` (bound to agent), counted as a wrong attempt on PC-13 only.
2. The file is replaced on disk after the dialog showed its hash → the agent runs only its staged copy; the hash sent
   to the server is the copy's.
3. Agent restarts (or crashes) during an override install → leftover Defender exclusions are removed at the next start.
4. Telegram link with roles older than 7 days asks `/install` → refused with the "open ServerGuard once" text.
5. A user who is not an interactive session (e.g. a service or another session) connects to the pipe → refused; the
   process is started only in the session of the process that sent the request.

---

### Task 1: Shared contracts and pure rules (Core)

**Files:**
- Create: `src/ServerGuard.Core/Software/InstallCodes.cs`
- Test: `tests/ServerGuard.Core.Tests/InstallCodeRulesTests.cs`

**Interfaces:**
- Produces (namespace `ServerGuard.Core.Software`):
  - `enum InstallDeviceKind { Workstation, Server, DomainController }`
  - `static class InstallRules`:
    - `InstallDeviceKind Classify(string? os, string machineName, IReadOnlyList<string>? dcHostNames)`
      (dcHostNames are FQDNs; match by short name, case-insensitive; `null` list = unreadable)
    - `bool MayIssue(IEnumerable<string> roles, InstallDeviceKind kind)`
    - `bool MayOverride(IEnumerable<string> roles)` (SuperAdmin)
    - `string NewCode()` (6 digits, `RandomNumberGenerator`, leading zeros kept)
    - `string Hash(Guid agentId, string code)` (SHA-256 hex of `agentId:N + ":" + digits`, spaces stripped)
    - `string Display(string code)` → `"482 913"`
  - `static class InstallReasons` consts: `Wrong="wrong"`, `Expired="expired"`, `Blocked="blocked"`,
    `NotAllowed="notAllowedOnThisDevice"`, `OverrideNeeded="overrideNeeded"`, `OverrideNotAllowed="overrideNotAllowed"`,
    `BadPin="badPin"`, `Unreachable="unreachable"`.
  - `static class ScanOutcomes` consts: `Clean="clean"`, `Unavailable="unavailable"`, `Detected="detected"`.
  - Records: `InstallRedeemRequest(string Code, string FileName, string Sha256, string? Signer, long SizeBytes, string Scan, string? Threat, string? OverridePin)`,
    `InstallRedeemResponse(bool Ok, string? Reason, string? IssuedTo)`, `InstallRevokeRequest(string Code)`,
    `InstallOverrideRequest(string Code, string FileName, string Sha256, string Threat)`,
    `InstallOverrideResponse(bool Ok, string? Reason)`,
    `InstallResultReport(string Code, string FileName, string Sha256, int? ExitCode, string Outcome)`,
    `InstallCodeIssued(string Machine, string Code, DateTimeOffset ExpiresUtc)`.

- [ ] **Step 1: Write the failing tests**
  - `Classify("Windows 11 Pro", "PC-12", ["dc01.contoso.local"]) == Workstation`
  - `Classify("Windows Server 2022 Standard", "SRV-01", ["dc01.contoso.local"]) == Server`
  - `Classify("Windows Server 2022 Standard", "DC01", ["DC01.contoso.local"]) == DomainController`
  - `Classify(null, "X", [])  == Server`; `Classify("Windows Server 2019", "SRV-01", null) == DomainController`
  - `MayIssue(["Helpdesk"], Workstation)` true; `MayIssue(["Helpdesk"], Server)` false;
    `MayIssue(["SuperAdmin"], Server)` true; `MayIssue(["SuperAdmin"], DomainController)` false;
    `MayIssue(["Auditor"], Workstation)` false; role match is case-insensitive.
  - `MayOverride(["Helpdesk"])` false, `MayOverride(["superadmin"])` true.
  - `NewCode()` 1000 times: always 6 ASCII digits.
  - `Hash(id, "482 913") == Hash(id, "482913")`; differs for another agent id.
- [ ] **Step 2: Run** `dotnet test tests/ServerGuard.Core.Tests --filter InstallCodeRulesTests` — Expected: build FAIL (types missing).
- [ ] **Step 3: Implement** `InstallCodes.cs` with the signatures above.
- [ ] **Step 4: Run** the same filter — Expected: PASS.
- [ ] **Step 5: Checkpoint** (build + filter green).

### Task 2: `InstallCodeService` — issue, redeem, revoke, override (server)

**Files:**
- Create: `src/ServerGuard.Software/InstallCodeService.cs`
- Test: `tests/ServerGuard.Core.Tests/InstallCodeServiceTests.cs`

**Interfaces:**
- Consumes: Task 1; `AgentRegistry.Get(Guid)` / `List()`; `IAuditLog`; `AlertService.Raise`; `TimeProvider`.
- Produces: `public sealed class InstallCodeService(AgentRegistry agents, IAuditLog audit, AlertService alerts, TimeProvider clock, Func<CancellationToken, Task<IReadOnlyList<string>?>> dcHostNames)`
  - `Task<InstallCodeIssued> IssueAsync(string user, IReadOnlyList<string> roles, Guid agentId, string via, CancellationToken ct)`
    — throws `UnauthorizedAccessException` (role/kind, message bilingual), `InvalidOperationException` (rate limit).
    `via` is `"telegram"` or `"web"` (audit source).
  - `IReadOnlyList<AgentSummary> FindDevice(string text)` — exact short-name match first; else up to 5 names containing it.
  - `Task<InstallRedeemResponse> RedeemAsync(AgentRecord agent, InstallRedeemRequest req, CancellationToken ct)`
  - `Task RevokeAsync(AgentRecord agent, string code, CancellationToken ct)` (only if the code matches)
  - `Task<(InstallOverrideResponse Response, string? Pin, string? Owner)> RequestOverrideAsync(AgentRecord agent, InstallOverrideRequest req, CancellationToken ct)`
  - `Task ReportAsync(AgentRecord agent, InstallResultReport r, CancellationToken ct)` (audit `install.run`; warning
    alert `install-override:{agentId}` when an override was used for that hash)
- State (memory, one lock): per agent `{ Hash, IssuedTo, Roles, ExpiresUtc, Failed }`, per agent `BlockedUntil`,
  per user issue times (last hour), per (agent, sha256) override `{ PinHash, ExpiresUtc, Used }`.
- Audit actions exactly: `install.code.issued`, `install.code.wrong`, `install.code.revoked`, `install.code.used`,
  `install.run`, `install.override.requested`, `install.override.used`.

- [ ] **Step 1: Write the failing tests** (ManualClock; an `AgentRegistry` with enrolled agents PC-12 "Windows 11 Pro",
  PC-13, SRV-01 "Windows Server 2022", DC01 "Windows Server 2022"; dc list `["DC01.contoso.local"]`):
  - `Issue_then_redeem_on_same_device_ok` → `Ok`, `IssuedTo == "tech1"`; second redeem in window also `Ok`.
  - `Code_from_other_device_is_wrong` (Review Focus 1): PC-12's code on PC-13 → `Wrong`.
  - `Expired_after_15_minutes` → at +15m01s `Expired`.
  - `New_code_kills_old` → old code `Wrong`, new `Ok`.
  - `Five_wrong_blocks_for_15_minutes` → 6th attempt (even correct code) `Blocked`; after +15m a fresh code works.
  - `Helpdesk_cannot_issue_for_server`, `Nobody_can_issue_for_dc` → `UnauthorizedAccessException`.
  - `Eleventh_code_in_an_hour_refused` → `InvalidOperationException`.
  - `Revoke_ends_code` → redeem after revoke `Wrong`.
  - `Detected_without_pin_needs_override` → `OverrideNeeded`.
  - `Override_by_helpdesk_refused` → `OverrideNotAllowed`, no Pin.
  - `Override_pin_bound_to_hash_and_single_use`: SuperAdmin code; pin works once for sha A; second use `BadPin`;
    same pin for sha B `BadPin`; after +5m01s `BadPin`.
  - Audit list contains the expected action names for each path.
- [ ] **Step 2: Run** `--filter InstallCodeServiceTests` — Expected: build FAIL.
- [ ] **Step 3: Implement** the service. Constant-time compare (`CryptographicOperations.FixedTimeEquals`). A redeem
  re-classifies the device (DC list read again) and refuses `NotAllowed` if the issuer's roles no longer fit.
  Wrong attempts are counted per agent even when that agent has no code.
- [ ] **Step 4: Run** the filter — Expected: PASS.
- [ ] **Step 5: Checkpoint.**

### Task 3: Endpoints and DI (server)

**Files:**
- Modify: `src/ServerGuard.Software/SoftwareModule.cs` (register service, map endpoints)
- Test: `tests/ServerGuard.Core.Tests/InstallCodeEndpointTests.cs` (only if the project already has an endpoint test
  pattern; otherwise covered by Task 2 and the preview in Task 8 — ruling for the executor)

**Interfaces:**
- Consumes: Task 2; `DomainService.GetDomainInfoAsync(ct).DomainControllers[].HostName` for `dcHostNames`
  (exceptions → `null`); `GovernanceModule.RolesOf(HttpContext)` style role reading (claim `GovernanceModule.RoleClaim`).
- Produces:
  - Agent (anonymous group, auth with `X-Agent-Id` + `Bearer` exactly like `/api/agent/report`):
    `POST /api/agent/install-codes/redeem` (InstallRedeemRequest → InstallRedeemResponse),
    `POST /api/agent/install-codes/revoke`, `POST /api/agent/install-codes/override` (returns
    `InstallOverrideResponse`; on success sends the PIN, see Task 4), `POST /api/agent/install-codes/result`.
  - Web: `POST /api/install-codes/{agentId:guid}` (ViewDashboard; roles checked by the service) → `InstallCodeIssued`;
    403 `{ error }` on refusal, 429 on rate limit.
  - Agent endpoints rate-limited with the existing `"enroll"`-style limiter or a new fixed window of 30/min per agent.

- [ ] **Step 1:** Map the endpoints and register `InstallCodeService` as a singleton.
- [ ] **Step 2: Run** `dotnet build ServerGuard.slnx` — Expected: 0 warnings, 0 errors.
- [ ] **Step 3: Checkpoint.**

### Task 4: Telegram `/install` and messages to users (bot)

**Files:**
- Modify: `src/ServerGuard.Core/Software/InstallCodes.cs` (two interfaces), `src/ServerGuard.ChatApprovals/ChatApprovalService.cs`,
  `src/ServerGuard.ChatApprovals/ChatApprovalsModule.cs`, `src/ServerGuard.Software/SoftwareModule.cs` (override endpoint
  sends messages), `src/ServerGuard.Software/InstallCodeService.cs` (`ChatReplyAsync`)
- Test: `tests/ServerGuard.Core.Tests/ChatInstallCodeTests.cs` (fake `ITelegramApi` as existing chat tests do)

**Interfaces:** (ChatApprovals and Software do not reference each other; both talk through Core interfaces)
- Add to `src/ServerGuard.Core/Software/InstallCodes.cs`:
  - `interface IInstallCodeChat { Task<string> ChatReplyAsync(string user, IReadOnlyList<string> roles, string deviceText, CancellationToken ct); }`
    — implemented by `InstallCodeService` (registered as `IInstallCodeChat` too in `SoftwareModule`).
  - `interface IChatMessenger { Task<bool> MessageUserAsync(string user, string text, CancellationToken ct); Task<int> MessageRoleAsync(string role, string text, string? exceptUser, CancellationToken ct); }`
    — implemented by `ChatApprovalService` (active links only; `MessageRoleAsync` uses the link's roles), registered in
    `ChatApprovalsModule` as `services.AddSingleton<IChatMessenger>(sp => sp.GetRequiredService<ChatApprovalService>())`.
- `ChatApprovalService` gets a last optional constructor parameter `Func<IInstallCodeChat?>? installCodes = null`,
  wired as `() => sp.GetService<IInstallCodeChat>()` (resolved at call time: no DI cycle).
- The override endpoint (Task 3, `SoftwareModule`) resolves `IChatMessenger` (may be absent → override refused with
  "Telegram is not set up").

Exact bot texts:
- Success: `🔐 كود التثبيت لـ {machine}: {code} — صالح 15 دقيقة، للجهاز ده بس.\n🔐 Install code for {machine}: {code} — valid 15 min, this device only.`
- No match: `مفيش جهاز بالاسم ده. / No device by that name.` + up to 5 close names, one per line.
- Usage (no argument): `اكتب: /install اسم-الجهاز / Type: /install device-name`
- Roles stale: the existing "Open ServerGuard once…" text. Not allowed: the service's bilingual message.
- Override PIN to owner: `⚠ تخطّي الأنتي فيروس لـ {file} على {machine}؟\nالتهديد: {threat}\nPIN: {pin} (5 دقايق)\n⚠ Override antivirus for {file} on {machine}? Threat: {threat}. PIN: {pin} (5 min)`
- Info to other SuperAdmins: `ℹ {owner} طلب تخطّي الأنتي فيروس لـ {file} على {machine} ({threat}). / {owner} asked to override antivirus for {file} on {machine} ({threat}).`

- [ ] **Step 1: Write the failing tests:** `/install PC-12` from a linked Helpdesk user → one message containing
  `PC-12` and a 6-digit group; stale roles (RefreshedUtc −8 days) → stale text, no code (Review Focus 4);
  unlinked → existing "not linked" behaviour; `/install` alone → usage text; `MessageRoleAsync("SuperAdmin", …, exceptUser: "boss")` skips boss.
- [ ] **Step 2: Run** `--filter ChatInstallCodeTests` — Expected: FAIL.
- [ ] **Step 3: Implement** (command handled in the private-text branch before the 6/8-digit checks).
- [ ] **Step 4: Run** filter — PASS. Full `dotnet test` — PASS.
- [ ] **Step 5: Checkpoint.**

### Task 5: Agent install broker — staging, scan, exclusions (agent, testable parts)

**Files:**
- Modify: `src/ServerGuard.Agent/ServerGuard.Agent.csproj` (`net10.0-windows`, `<UseWindowsForms>true</UseWindowsForms>`)
- Modify: `tests/ServerGuard.Core.Tests/ServerGuard.Core.Tests.csproj` (`net10.0-windows`)
- Create: `src/ServerGuard.Agent/Install/InstallBroker.cs`, `src/ServerGuard.Agent/Install/DefenderScan.cs`,
  `src/ServerGuard.Agent/Install/ExclusionLedger.cs`
- Modify: `src/ServerGuard.Agent/ServerClient.cs` (4 calls)
- Test: `tests/ServerGuard.Core.Tests/AgentInstallBrokerTests.cs`

**Interfaces:**
- Produces:
  - `ServerClient`: `Task<InstallRedeemResponse> RedeemInstallAsync(Guid agentId, string secret, InstallRedeemRequest r, CancellationToken ct)`,
    `RevokeInstallAsync(…, InstallRevokeRequest, ct)`, `Task<InstallOverrideResponse> RequestOverrideAsync(…)`,
    `ReportInstallAsync(…, InstallResultReport, ct)`. Network failure → `Reason = Unreachable`.
  - `static (string Outcome, string? Threat) DefenderScan.Parse(int exitCode, string output)` — exit 0 → Clean;
    exit 2 → Detected, threat from the first line `Threat                  : {name}`; anything else → Unavailable.
  - `Task<(string Outcome, string? Threat)> DefenderScan.RunAsync(string file, CancellationToken ct)` —
    `%ProgramFiles%\Windows Defender\MpCmdRun.exe -Scan -ScanType 3 -File "<file>" -DisableRemediation`,
    5-minute timeout; missing exe or timeout → Unavailable.
  - `ExclusionLedger(string dir)`: `Add(string path, string process)`, `IReadOnlyList<(string Path,string Process)> Pending()`,
    `Remove(string path)`; file `exclusions.json` in `dir`. Applying/removing runs
    `Add-MpPreference/Remove-MpPreference -ExclusionPath … -ExclusionProcess …` through the agent's existing
    PowerShell runner.
  - `InstallBroker(string dataDir, ServerClient client, Func<(Guid Id, string Secret)> identity)`:
    - `Task<StagedFile> StageAsync(string sourcePath, CancellationToken ct)` → `record StagedFile(Guid Id, string Path, string FileName, string Sha256, string? Signer, long Size, string Scan, string? Threat)`;
      copies into `{dataDir}\install\{guid}\` (ACL: SYSTEM + Administrators full, inheritance off), hashes **the copy**.
    - `Task<InstallRedeemResponse> RedeemAsync(StagedFile f, string code, string? pin, CancellationToken ct)`
    - `Task<int?> RunAsync(StagedFile f, int sessionId, bool excluded, CancellationToken ct)` (uses Task 6 launcher;
      `.msi` → `msiexec.exe /i "<copy>"`; 2-hour limit; removes exclusions and the staging folder after)
    - `Task CleanupLeftoversAsync()` — called at agent start: removes ledger exclusions and stale staging folders.

- [ ] **Step 1: Write the failing tests:** `Parse(0,"")==Clean`; `Parse(2, sample)` → Detected + `"Trojan:Win32/Contoso.A"`;
  `Parse(-1,"")==Unavailable`; `StageAsync` on a temp file → copy exists, `Sha256` equals the source's hash, and
  overwriting the source afterwards does not change the copy (Review Focus 2); ledger survives a new instance and
  `Pending()` lists what `Add` wrote until `Remove` (Review Focus 3).
- [ ] **Step 2: Run** `--filter AgentInstallBrokerTests` — FAIL.
- [ ] **Step 3: Implement.** Signer: `X509Certificate.CreateFromSignedFile` subject CN or `null` (no trust check
  needed for display; the server records it as-is).
- [ ] **Step 4: Run** filter — PASS; full build 0 warnings (TFM change may surface CA1416 fixes; fix, don't suppress).
- [ ] **Step 5: Checkpoint.**

### Task 6: Pipe server and session launcher (agent, Windows-only)

**Files:**
- Create: `src/ServerGuard.Agent/Install/InstallPipe.cs`, `src/ServerGuard.Agent/Install/SessionLauncher.cs`,
  `src/ServerGuard.Agent/Install/InstallVerb.cs`
- Modify: `src/ServerGuard.Agent/AgentWorker.cs` (start pipe + `CleanupLeftoversAsync` + `InstallVerb.Register()` at start),
  `src/ServerGuard.Agent/Program.cs` (`uninstall` calls `InstallVerb.Unregister()`)
- Test: `tests/ServerGuard.Core.Tests/AgentInstallPipeTests.cs` (protocol round-trip only)

**Interfaces:**
- Pipe name `ServerGuard.Install`; ACL: SYSTEM full, `INTERACTIVE` (S-1-5-4) read/write; max 4 instances; one
  request per connection; JSON lines.
  - `record InstallPipeRequest(string Action, string? Path, Guid? StagedId, string? Code, string? Pin)` —
    Action ∈ `inspect | install | override | done`.
  - `record InstallPipeReply(string State, StagedFile? File, string? Reason, string? IssuedTo, int? ExitCode)` —
    State ∈ `inspected | needsOverride | pinSent | started | finished | refused | error`.
  - Staged files are kept per client session id; a request naming a `StagedId` from another session is refused.
- `SessionLauncher.Start(string exe, string args, int sessionId) -> Process`: SYSTEM token →
  `DuplicateTokenEx` → `SetTokenInformation(TokenSessionId)` → `CreateProcessAsUser` with desktop `winsta0\default`.
  The session id comes from `GetNamedPipeClientProcessId` → `ProcessIdToSessionId`; session 0 is refused
  (Review Focus 5).
- `InstallVerb.Register()`: `HKLM\SOFTWARE\Classes\exefile\shell\ServerGuardInstall` and `…\Msi.Package\shell\ServerGuardInstall`:
  `MUIVerb` = `تثبيت عن طريق ServerGuard` when `GetUserDefaultUILanguage()` primary id is Arabic (0x01), else
  `Install with ServerGuard`; `Icon` = agent exe; `command` = `"<agent exe>" install-ui "%1"`.
  (Do not rely on `CultureInfo`: the published agent uses invariant globalization.)

- [ ] **Step 1: Write the failing test:** request/reply JSON round-trip and `Action` validation (unknown action → `refused`).
- [ ] **Step 2: Run** `--filter AgentInstallPipeTests` — FAIL.
- [ ] **Step 3: Implement** pipe, launcher, verb; wire into `AgentWorker`.
- [ ] **Step 4: Run** filter — PASS; `dotnet build ServerGuard.slnx` 0 warnings.
- [ ] **Step 5: Checkpoint.**

### Task 7: `install-ui` dialog (agent exe, user mode)

**Files:**
- Create: `src/ServerGuard.Agent/Install/InstallDialog.cs`, `src/ServerGuard.Agent/Install/InstallTexts.cs`
- Modify: `src/ServerGuard.Agent/Program.cs` (`case "install-ui": return InstallDialog.Run(args);`)
- Test: `tests/ServerGuard.Core.Tests/InstallTextsTests.cs`

**Interfaces:**
- `InstallTexts.For(bool arabic)` → record of every string; `InstallTexts.Reason(string reason, bool arabic)` maps each
  `InstallReasons` const to a sentence (unknown → generic error). Arabic → form `RightToLeft = Yes`, `RightToLeftLayout = true`.
- Dialog flow: open → pipe `inspect` (show "Checking the file…") → file name, signer or "⚠ Not signed", scan line
  ("✔ Scanned" / "⚠ This file was not scanned" / red threat name), code box, **Install**.
  `Ok` → "This code belongs to: {IssuedTo}", "Installing…", then exit code and **Done** (sends `done` → revoke) and Close.
  `needsOverride` → red panel: threat, file, SHA-256, signer, "Installing this can infect the PC", checkbox
  "I understand", **Install anyway** (→ `override`, state `pinSent`) → PIN box → `install` with code + pin.
- No admin rights; if the pipe is missing: "ServerGuard Agent is not running on this PC."

- [ ] **Step 1: Write the failing tests:** every `InstallReasons` const has a non-empty Arabic and English sentence;
  `For(true)` and `For(false)` have no empty strings (reflection over the record).
- [ ] **Step 2: Run** `--filter InstallTextsTests` — FAIL.
- [ ] **Step 3: Implement** texts and the dialog.
- [ ] **Step 4: Run** filter — PASS; full build 0 warnings; full `dotnet test` — PASS.
- [ ] **Step 5: Checkpoint.**

### Task 8: Web button, docs, preview

**Files:**
- Modify: `web/src/pages/Agents.tsx` (row action "Install code"), `web/src/api.ts` (`installCode(agentId)`),
  `web/src/i18n/en.json`, `web/src/i18n/ar.json` (keys `instCode.*`)
- Modify: `deploy/INSTALL.md` (short "Install codes" note: verb appears after the agent updates; how to get a code;
  override needs SuperAdmin)

**Interfaces:**
- Consumes: `POST /api/install-codes/{agentId}` → `{ machine, code, expiresUtc }`.
- Dialog shows the code large (`482 913`), the device, a live countdown to `expiresUtc`, and "This device only";
  error from the server shown as the dialog's message. Button hidden for DC rows is **not** required (the server
  refuses); show the server's message.

- [ ] **Step 1:** Implement the button, dialog and i18n (en + ar).
- [ ] **Step 2: Run** from `web/`: tsc, eslint, vite build — all clean.
- [ ] **Step 3: Preview** (back up `artifacts/dev-data` first; serverguard-http on port 5180): Agents page in Arabic
  RTL and English LTR, open the dialog for a seeded contoso workstation; check a refusal message for a server with a
  Helpdesk-only user if the dev login allows it. Restore dev-data and compare hashes.
- [ ] **Step 4: Run** `dotnet build ServerGuard.slnx` and `dotnet test` — 0 warnings, all green.
- [ ] **Step 5: Checkpoint.**

## Not testable here (say so in the hand-over)

The real elevation in a user session, the Explorer verb, Defender scans/exclusions and Telegram delivery need a real
domain PC with the new agent; they are covered by code review and unit tests of the pure parts only.
