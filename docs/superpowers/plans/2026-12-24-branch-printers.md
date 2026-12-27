# Branch Printers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Create network printers on the print server from ServerGuard, group them by branch, and deploy them with Group Policy to branches, computers, computer groups, users, user groups, user OUs or everyone.

**Architecture:** Pure rules (names, ports, uids, Printers.xml) live in static, unit-tested code. A new `PrintServerAdmin` runs the print-server PowerShell (driver, port, printer, Branch Office Direct Printing). `PrinterService` keeps the state (printer records + assignments), resolves branches from `JoinService`, and deploys the one GPO "ServerGuard Printers". Network > Printers is regrouped by branch.

**Tech Stack:** .NET 10, xUnit (`FakeExecutor` in tests/ServerGuard.Core.Tests/DirectoryTests.cs), PowerShell PrintManagement/GroupPolicy/ActiveDirectory via `PsCommand`, React + MUI 7 + react-query + i18next.

**Spec:** docs/superpowers/specs/2026-12-24-branch-printers-design.md

## Global Constraints
- Only touch this feature's files; never stash, reset or switch branches. Other sessions edit this folder.
- No real company data in code, tests or docs: use contoso, `CONTOSO`, 10.147.17.x / 192.168.1.x examples.
- All PowerShell through `PsCommand.Of(...).With(...)` parameters; never build script strings from user input.
- Creation (driver/port/printer) only when the print server is this machine (`Environment.MachineName`); a remote print server stays list-only.
- Endpoints stay under `/api/printers`, policy `Policies.ManageDomain`, wrapped in `Guarded`, audited with `Audit(...)`.
- Every new UI string in en and ar (web/src/i18n.ts); Arabic RTL; IPs and paths rendered with `dir="ltr"`.
- Do not commit until the admin asks. Done = `dotnet build ServerGuard.slnx` 0 warnings, `dotnet test` green, from `web/`: `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js src`, `node node_modules/vite/bin/vite.js build`, preview check (port 5180) in ar + en with artifacts/dev-data backed up and restored.

## Review Focus
1. Existing printers.json (assignments with target `group`/`ou`, no printer records) must load and deploy exactly as before → Task 2 test `Legacy_targets_read_as_user_kinds`, Task 3 test `Old_state_file_loads`.
2. A printer assigned twice to one user (branch + userGroup) must stay while either matches → Task 2 test `One_item_per_printer_ors_targets`.
3. Two branches using the same LAN IP must get different ports → Task 1 test `Port_name_carries_branch_prefix`.
4. Hostile names (`..\`, quotes, `;`) in share name, host or INF path are refused before any PowerShell runs → Task 1 tests `Rejects_bad_*`.
5. Deleting a printer ServerGuard did not create must never call `Remove-Printer` → Task 4 test `Delete_unmanaged_only_forgets_it`.

---

### Task 1: Printer rules (pure)

**Files:**
- Create: `src/ServerGuard.Network/Printers/PrinterRules.cs`
- Test: `tests/ServerGuard.Core.Tests/BranchPrinterTests.cs`

**Interfaces:**
- Produces (static class `PrinterRules`):
  - `string ShareName(string? value)`: trimmed, 1-80 chars, none of `\ / : * ? " < > | ;` and no leading/trailing dot; else `ArgumentException("Share name ...")`.
  - `string Host(string? value)`: IPv4/IPv6 literal or DNS name `^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$`; else `ArgumentException`.
  - `string Unc(string? value)`: the existing regex from `PrinterService.AddAsync` (moved here).
  - `string InfPath(string? value)`: rooted local path (`C:\...`), ends `.inf` (case-insensitive), no `..` segment, not UNC; else `ArgumentException`.
  - `string PortName(string? branchPrefix, string host)`: `SG_<PREFIX>_<host>` (prefix upper-cased; `GEN` when null), `:` in IPv6 replaced by `-`.
  - `Guid ItemUid(string unc, bool defaultItem)`: deterministic GUID from MD5 of `(defaultItem ? "default:" : "printer:") + unc.ToLowerInvariant()`.
  - `string HostOf(string unc)`: server part of `\\server\share`.

- [ ] **Step 1: Write the failing tests** in `BranchPrinterTests`:
  - `Port_name_carries_branch_prefix`: `PortName("cai","192.168.1.50") == "SG_CAI_192.168.1.50"`, `PortName("alx","192.168.1.50") == "SG_ALX_192.168.1.50"`, `PortName(null,"prn1.contoso.local") == "SG_GEN_prn1.contoso.local"`, `PortName("x","fe80::1") == "SG_X_fe80--1"`.
  - `Item_uid_is_stable_and_case_blind`: `ItemUid(@"\\SRV\HP",false) == ItemUid(@"\\srv\hp",false)`, and `!= ItemUid(@"\\SRV\HP",true)`.
  - `Rejects_bad_share_names` (Theory): `""`, `"a\\b"`, `"x\"y"`, `"a;b"`, `".hidden"`, 81 chars → throws.
  - `Rejects_bad_hosts` (Theory): `"192.168.1.50;rm"`, `"-x"`, `"a b"` → throws; `"10.147.17.20"` and `"prn1.contoso.local"` pass.
  - `Rejects_bad_inf_paths` (Theory): `@"\\srv\d\x.inf"`, `@"C:\drv\..\x.inf"`, `@"C:\drv\x.exe"`, `"x.inf"` → throws; `@"C:\Drivers\HP\hpcu.inf"` passes.
- [ ] **Step 2:** `dotnet test --filter BranchPrinterTests` → FAIL (type missing).
- [ ] **Step 3:** Implement `PrinterRules`. Make `PrinterService.AddAsync` use `PrinterRules.Unc`.
- [ ] **Step 4:** `dotnet test --filter BranchPrinterTests` → PASS.

### Task 2: Targets and Printers.xml

**Files:**
- Modify: `src/ServerGuard.Network/Printers/PrinterService.cs` (records + `PrintersXml`)
- Modify: `tests/ServerGuard.Core.Tests/GovernanceNetworkPlatformTests.cs` (existing `Printers_xml_has_group_and_ou_filters` → new signature)
- Test: `tests/ServerGuard.Core.Tests/BranchPrinterTests.cs`

**Interfaces:**
- Consumes: `PrinterRules.ItemUid`.
- Produces:
  - `PrinterTargets` constants: `Everyone="everyone"`, `Branch="branch"`, `Computer="computer"`, `ComputerGroup="computerGroup"`, `User="user"`, `UserGroup="userGroup"`, `UserOu="userOu"`; legacy `Group="group"`, `Ou="ou"`; `static string Normalize(string target)` maps `group→userGroup`, `ou→userOu`.
  - `PrinterAssignment(Guid Id, string Unc, string Target, string? TargetDn, string? TargetName, string? TargetSid, bool Default, Guid? TargetBranch = null)`.
  - `static string PrintersXml(IEnumerable<PrinterAssignment> assignments, Func<string, string?> branchOuOfPrinter, Func<Guid, string?> ouOfBranch, string netbios, DateTime changed)`; throws `ArgumentException` naming the printer when a branch printer or branch target has no OU.

Rules for the XML (spec "Targeting"):
- Group assignments by UNC (case-insensitive), in first-seen order. Per printer emit, in this order:
  1. if any assignment is `Default`: a **default item** (`uid = ItemUid(unc,true)`, `default="1"`, **no** `removePolicy`) whose OR-collection holds only the default assignments;
  2. the **main item** (`uid = ItemUid(unc,false)`, `default="0"`, `removePolicy="1"`) whose OR-collection holds all assignments.
- Both items: `action="U"`, `deleteAll="0"`, `userContext="1"`, `bypassErrors="1"`.
- Filters: `<FilterCollection bool="AND" not="0">` with one child per assignment, each child `bool="OR"`; drop the collection when any assignment in it is `everyone`. Then, if `branchOuOfPrinter(unc)` is not null, add `<FilterOrgUnit bool="AND" not="0" name=<ou> userContext="0" directMember="0"/>`. No `<Filters>` when both are empty.
- Child per kind: branch → `FilterOrgUnit userContext="0"` with `ouOfBranch(TargetBranch)`; computer → `FilterComputer type="NETBIOS" name=<TargetName>`; computerGroup → `FilterGroup userContext="0" name="<NETBIOS>\<name>" sid`; user → `FilterUser name="<NETBIOS>\<name>" sid`; userGroup → `FilterGroup userContext="1"` (as today); userOu → `FilterOrgUnit userContext="1"` (as today).

- [ ] **Step 1: Write the failing tests** in `BranchPrinterTests`:
  - `One_item_per_printer_ors_targets`: two assignments on `\\SRV\HP` (userGroup HR, branch B) → exactly one `SharedPrinter` with `removePolicy="1"`, `action="U"`, a `FilterCollection` with two children both `bool="OR"`.
  - `Branch_printer_is_and_ed_with_branch_ou`: printer in branch with OU `OU=Cairo,DC=contoso,DC=local` assigned to user `ahmed` → last child of `Filters` is `FilterOrgUnit` with that name, `bool="AND"`, `userContext="0"`.
  - `Default_item_comes_first_without_remove_policy`: one default + one non-default assignment → two items, first `default="1"` and no `removePolicy`, second `default="0"`, uids equal `ItemUid(unc,true)` / `ItemUid(unc,false)`.
  - `Everyone_drops_the_collection`: everyone + userGroup on a General printer → no `Filters` element.
  - `Computer_targets_use_machine_context`: computer `PC-CAI-01` → `FilterComputer name="PC-CAI-01" type="NETBIOS"`; computerGroup → `FilterGroup userContext="0"`.
  - `Branch_without_ou_throws`: `ouOfBranch` returns null → `ArgumentException` containing the UNC.
  - `Legacy_targets_read_as_user_kinds`: `Normalize("group")=="userGroup"`, `Normalize("ou")=="userOu"`, and an assignment with target `group` produces `FilterGroup userContext="1"`.
  - Update the existing test to the new signature (`_ => null, _ => null`) and to the new shape (items now `action="U"`; the default assignment's printer emits two items).
- [ ] **Step 2:** `dotnet test --filter "BranchPrinterTests|SophosPrintersCertificatesTests"` → FAIL.
- [ ] **Step 3:** Implement the records and `PrintersXml`.
- [ ] **Step 4:** Same filter → PASS.

### Task 3: State, branches and assignments

**Files:**
- Modify: `src/ServerGuard.Network/Printers/PrinterService.cs`
- Modify: `src/ServerGuard.Network/NetworkModule.cs` (DI only if the constructor changes need it)
- Test: `tests/ServerGuard.Core.Tests/BranchPrinterTests.cs`

**Interfaces:**
- Consumes: Task 1, Task 2, `JoinService.Branches()` (`BranchView.Id/Name/Prefix/OuDn`).
- Produces:
  - `PrinterRecord(Guid Id, string Unc, Guid? BranchId, bool Managed, string? Host, string? Driver)` stored in `State.Printers` (new list; missing in old files = empty).
  - `PrinterView(Guid? Id, string Name, string Unc, string? Driver, string? Location, string? Status, string? Port, Guid? BranchId, bool Managed, bool OnServer)`.
  - `PrinterBranch(Guid Id, string Name, string Prefix, bool HasOu)`.
  - `PrinterOverview(string PrintServer, bool Local, IReadOnlyList<PrinterView> Printers, IReadOnlyList<PrinterBranch> Branches, IReadOnlyList<PrinterAssignment> Assignments, bool Deployed, Guid? GpoId, DateTimeOffset? DeployedUtc, bool AllowServerDrivers, string? Error)`; `Local` = print server is this machine.
  - `PrinterAssignmentRequest(string Unc, string Target, string? TargetDn, bool Default, string? TargetName = null, Guid? TargetBranch = null)`.
  - `Task<PrinterRecord> RegisterAsync(RegisterPrinterRequest r, CancellationToken ct)` with `RegisterPrinterRequest(string Unc, Guid? BranchId)`: upsert by UNC (moves an existing record to another branch; keeps `Managed`). Tries `Get-Printer -ComputerName <host>`; failure is not an error (record saved, overview shows it without status).
  - `PrinterService` constructor gains `JoinService join`.
- `OverviewAsync`: shared printers from the server merged with records by UNC; server printers without a record show as General, `Managed=false`; records whose printer is not on the server show with `OnServer=false`.
- `AddAsync` per kind: computer → `DirectoryValidation.ComputerName(TargetName)`, verify `Get-ADComputer`; computerGroup/userGroup → `Get-ADGroup` SID (as today); user → `Get-ADUser -Identity <Sam>` SID + SamAccountName; branch → `TargetBranch` must exist and have an OU; userOu → DN. Assigning a printer whose record has a branch without OU → `ArgumentException("Give branch <name> an OU first (Branches).")`. Duplicate check uses the normalized target.

- [ ] **Step 1: Write the failing tests** (with `FakeExecutor`; JoinService fed through its file-backed store under a temp `JsonFile` root as other tests do, or a small `Func<IReadOnlyList<BranchView>>` seam if JoinService is hard to build; pick the seam if needed and note it):
  - `Old_state_file_loads`: a printers.json with only `PrintServer` and two legacy assignments → overview returns both assignments, `Printers` from the server, no exception.
  - `Register_moves_printer_to_branch`: register `\\SRV\HP` with branch A, then branch B → one record, `BranchId == B`.
  - `Branch_target_needs_an_ou`: branch with `OuDn=null` → `AddAsync` throws.
  - `User_target_stores_sid`: fake `Get-ADUser` returns `SID=S-1-5-21-1-2-3-5000`, `SamAccountName=ahmed` → assignment `TargetSid` and `TargetName` set.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.

### Task 4: Print server admin (create, drivers, delete)

**Files:**
- Create: `src/ServerGuard.Network/Printers/PrintServerAdmin.cs`
- Modify: `src/ServerGuard.Network/Printers/PrinterService.cs` (`CreateAsync`, `DeleteAsync` delegate to it and keep records)
- Test: `tests/ServerGuard.Core.Tests/BranchPrinterTests.cs`

**Interfaces:**
- Produces:
  - `PrinterDriverInfo(string Name, string? Manufacturer)`; `Task<IReadOnlyList<PrinterDriverInfo>> DriversAsync(CancellationToken)` → `Get-PrinterDriver`.
  - `CreatePrinterRequest(Guid? BranchId, string Name, string Host, string Driver, string? InfPath, string? ShareName, string? Location, string? Comment)`.
  - `PrintServerAdmin.CreateAsync(CreatePrinterRequest r, string? branchPrefix, string? branchName, CancellationToken ct) : Task<string /*unc*/>`, commands in order:
    1. if `InfPath` given: `Add-PrinterDriver -Name <Driver> -InfPath <path>`; else the driver must appear in `Get-PrinterDriver` (else `ArgumentException("Driver ... is not installed on the print server.")`);
    2. `Get-PrinterPort -Name <PortName>`: reuse if its `PrinterHostAddress` equals the host, `ArgumentException` if it points elsewhere; else `Add-PrinterPort -Name <PortName> -PrinterHostAddress <host>`;
    3. `Add-Printer -Name -DriverName -PortName -Shared -ShareName -Location (default branchName) -Comment`;
    4. `Set-Printer -Name <Name> -RenderingMode BranchOffice`.
  - `PrintServerAdmin.DeleteAsync(string name, CancellationToken)` → `Remove-Printer -Name`.
  - `PrinterService.CreateAsync(CreatePrinterRequest, CancellationToken) : Task<PrinterRecord>` (refuses when `!Local`, stores `Managed=true`), `PrinterService.DeleteAsync(Guid recordId, bool fromServer, CancellationToken) : Task<bool>` (removes the record and its assignments; calls `Remove-Printer` only when `fromServer && Managed && Local`).
- All inputs pass `PrinterRules` before any command.

- [ ] **Step 1: Write the failing tests:**
  - `Create_runs_port_printer_and_branch_office`: FakeExecutor answers `Get-PrinterDriver` with `HP Universal Printing PCL 6`, `Get-PrinterPort` empty → command names in order `Get-PrinterDriver, Get-PrinterPort, Add-PrinterPort, Add-Printer, Set-Printer`; `Add-PrinterPort` has `PrinterHostAddress=192.168.1.50`, `Name=SG_CAI_192.168.1.50`; `Set-Printer` has `RenderingMode=BranchOffice`; `Add-Printer` has switch `Shared`.
  - `Create_with_inf_installs_driver_first`: first command `Add-PrinterDriver` with `InfPath=C:\Drivers\HP\hpcu.inf`.
  - `Port_with_other_address_is_refused`: `Get-PrinterPort` returns `PrinterHostAddress=192.168.1.60` → throws, no `Add-Printer`.
  - `Delete_unmanaged_only_forgets_it`: record `Managed=false`, `fromServer=true` → no `Remove-Printer` command; record gone.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.

### Task 5: Deploy (drivers switch, default printer policy) and endpoints

**Files:**
- Modify: `src/ServerGuard.Network/Printers/PrinterService.cs` (`DeployAsync`)
- Modify: `src/ServerGuard.Network/NetworkModule.cs`
- Test: `tests/ServerGuard.Core.Tests/BranchPrinterTests.cs`

**Interfaces:**
- `DeployAsync(bool allowServerDrivers, CancellationToken)` (same signature) now:
  - writes `PrintersXml(assignments, unc => branch OU of its record, id => branch OU, netbios, now)`;
  - approved servers = print server + `PrinterRules.HostOf` of every assigned UNC (distinct);
  - when `allowServerDrivers`: computer-part values (`Set-GPRegistryValue`, all DWord unless noted) under `HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint`: `RestrictDriverInstallationToAdministrators=0`, `Restricted=1`, `TrustedServers=1`, `ServerList` (String, `;`-joined servers), `NoWarningNoElevationOnInstall=0`, `UpdatePromptSettings=0`; plus today's PackagePointAndPrint values;
  - when not: `Remove-GPRegistryValue` for the PointAndPrint key and the PackagePointAndPrint key (ignore "not found");
  - always: user-part `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows` `LegacyDefaultPrinterMode=1` (DWord);
  - bump the computer version too when computer values change (`NextMachineVersion(int)`: +1 in the low 16 bits) and keep `gPCUserExtensionNames` merge as today.
- Endpoints (all `ManageDomain`, `Guarded`, audited):
  - `GET /api/printers/drivers` → `DriversAsync`.
  - `POST /api/printers` (`CreatePrinterRequest`) → audit `printers.create` (+ `printers.driver.install` when `InfPath`).
  - `POST /api/printers/register` (`RegisterPrinterRequest`) → audit `printers.register`.
  - `DELETE /api/printers/{id:guid}?fromServer=bool` → audit `printers.delete`.
  - `POST /api/printers/refresh` body `RefreshPrintersBody(Guid? BranchId)` → queue `AgentCommandTypes.GpUpdate` (via `AgentRegistry.Queue(id, type, null, actor)`) to online agents whose `MachineName` is in `JoinService.Health()` machines of that branch (all agents when null); returns `{ queued }`; audit `printers.refresh`. An agent that refuses (`Queue` throws) is skipped and counted as failed.
  - Existing `printers.deploy` audit detail adds `drivers=<bool>`.

- [ ] **Step 1: Write the failing tests:**
  - `Machine_version_bump_keeps_the_user_part`: `NextMachineVersion((2 << 16) | 7) == (2 << 16) | 8`.
  - `Approved_servers_include_manual_hosts`: pure helper `static IReadOnlyList<string> ApprovedServers(string printServer, IEnumerable<string> uncs)` → `["SRV","BRANCH-PC"]` for `SRV` + `\\BRANCH-PC\HP` + `\\srv\x` (distinct, case-insensitive).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement deploy changes and endpoints. **Step 4:** Run → PASS; `dotnet build ServerGuard.slnx` → 0 warnings.

### Task 6: Web page and strings

**Files:**
- Modify: `web/src/api.ts` (types `PrinterView`, `PrinterBranch`, `PrinterDriverInfo`, new `PrinterOverview` fields, `PrinterAssignment.targetBranch`)
- Modify: `web/src/pages/Network.tsx` (`Printers` component; split into `web/src/pages/printers/` components if it passes ~300 lines)
- Modify: `web/src/i18n.ts` (`net.pr.*` en + ar)

**What the page shows (spec "UI"):**
- Header: print server, "status from the server" note, deploy state, **Deploy**, drivers switch with its warning text (what it allows and the risk; when off: "printers only work on PCs that already have the driver"), **Refresh now** (per branch section too).
- One card per branch (from `branches`) plus **General**. Each: printers table (name, host/IP `dir="ltr"`, driver, status, managed chip) and buttons **Add printer** (only when `local`) and **Add existing printer** (UNC + branch). A branch without OU shows a warning and no assign button.
- Per printer: its assignments (kind chip, target, default), **Add assignment** dialog: kind select (`branch` only for branch printers and fixed to that branch; `computer` free text; `computerGroup`/`userGroup` AD group picker as today; `user` user search; `userOu` OU DN; `everyone`), default checkbox, warning when the target already has a default; delete with ConfirmDialog.
- Delete printer: ConfirmDialog naming the printer, with "also remove from the print server" checkbox shown only when `managed && local`, text saying its assignments go too.
- Add printer dialog: branch, name, host, driver select (from `/api/printers/drivers`) or INF path field, share name, location (placeholder = branch name), comment.
- Note under assignments: default re-applied at each refresh; hand-made connection to the same printer is removed when the assignment ends.

- [ ] **Step 1:** Implement. **Step 2:** From `web/`: tsc, eslint, vite build → clean.

### Task 7: Verify

- [ ] **Step 1:** `dotnet build ServerGuard.slnx` (0 warnings) and `dotnet test` (all pass).
- [ ] **Step 2:** Back up `artifacts/dev-data`, seed two branches (one with OU `OU=Cairo,DC=contoso,DC=local`, one without) and printer records, start preview `serverguard-http`, check Network > Printers in en (LTR) and ar (RTL): branch grouping, add-printer dialog, assignment dialog kinds, drivers switch text, delete dialog. Do not press Deploy or create printers on this PC.
- [ ] **Step 3:** Stop the preview, restore dev-data and confirm hashes match the backup.
