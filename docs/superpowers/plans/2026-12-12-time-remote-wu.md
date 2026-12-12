# Time sync, remote support, and blocking Windows Update: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:**
- Admins set the domain's time source and time zone, and see and fix clock drift on every PC.
- Admins set up Remote Assistance / Remote Desktop for the IT group with one click.
- Admins stop Windows Update completely with a GPO template.

**Architecture:**
- Two new plug-in modules, `ServerGuard.TimeSync` and `ServerGuard.RemoteSupport`, following the `ServerGuard.Shortcuts` pattern (Add/Map extension methods, JSON state, audit).
- Agent contract extensions for time data, plus one new fixed command.
- A new entry in the existing GPO template library.

**Tech Stack:** .NET 10, ASP.NET Core minimal APIs, PowerShell GroupPolicy/AD modules, GPP XML in SYSVOL, React + MUI + i18next.

**Spec:** `docs/superpowers/specs/2026-12-12-time-remote-wu-design.md`

## Global Constraints
- **Windows-only code:** any class that is Windows-only gets `[SupportedOSPlatform("windows")]`, and so does its test class.
- **Build settings:** TreatWarningsAsErrors is on.
- **Module registration:** a new module is registered in all four of:
  - `ServerGuard.slnx`
  - `src/ServerGuard.Api/ServerGuard.Api.csproj`
  - `src/ServerGuard.Api/Program.cs` (inside `OperatingSystem.IsWindows()`)
  - `tests/ServerGuard.Core.Tests/ServerGuard.Core.Tests.csproj`
- **Agent commands:** the agent runs only fixed verbs. Arguments are validated on both sides.
- **Write endpoints:**
  - They live under `/api/gpo/...` so the `gpo-change` approval rule covers them, and need `ManageDomain`.
  - Exception: time endpoints that only queue agent commands go under `/api/timesync` with `ManageDirectory`, like other agent commands.
- **Translations:** every UI string goes in `web/src/i18n.ts`, in both en and ar.
- **Testing on this machine:** never change the time, time zone, RDP or Windows Update settings on the dev PC.

## Review Focus
1. **Older agents:** an agent older than this release sends no `ClockUtc`. The UI shows "—", not an offset of years. Test: `Offset_is_null_without_agent_clock`.
2. **Bad input:** the time zone id or NTP list comes from user input and goes to `tzutil` / `w32tm`. It must be rejected unless it is valid. Tests: `Peers_reject_injection`, `Agent_rejects_unknown_timezone`.
3. **Remote support Remove** must leave nothing granting access:
   - the group member action is REMOVE;
   - the registry policy values are removed.
   - Test: `Groups_xml_remove_uses_REMOVE`.
4. **Conflicting templates:** the WU block and the automatic WU template both set `NoAutoUpdate` with opposite values. The dialog warns about this. Test: `Wu_block_template_sets_full_block`.
5. **Group names with spaces or Arabic characters** must survive into Groups.xml and the RAUnsolicit value. Test: `Groups_xml_escapes_names`.

---

### Task 1: Windows Update block template
**Files:**
- Modify:
  - `src/ServerGuard.Core/GroupPolicy/GpoTemplates.cs`
  - `web/src/i18n.ts` (gpo.templates en/ar + `gpo.wuBlockNote`)
  - `web/src/pages/GroupPolicy.tsx`
- Test: `tests/ServerGuard.Core.Tests/PolicyAndFilesTests.cs`

- [ ] **Test `Wu_block_template_sets_full_block`:** template `windows-update-block`, scope `computer`, category `maintenance`. It contains:
  - AU `NoAutoUpdate`=1 and `UseWUServer`=1
  - `DisableWindowsUpdateAccess`=1, `SetDisableUXWUAccess`=1, `DoNotConnectToWindowsUpdateInternetLocations`=1, `ExcludeWUDriversInQualityUpdate`=1
  - `WUServer` and `WUStatusServer` = `http://127.0.0.1:8531`
  - `Windows Defender\Signature Updates` `FallbackOrder`=`MMPC`
- [ ] Add the template, and run the test.
- [ ] **UI:** when the template is `windows-update-block`, show an info Alert `gpo.wuBlockNote`. It says:
  - Defender still updates directly from Microsoft.
  - Don't link it together with the automatic update template.
  - These PCs show as "stale" on the Updates page.
  - Undo = unlink the GPO.

### Task 2: Agent time data and the `time-resync` command
**Files:**
- Modify:
  - `src/ServerGuard.Core/Agents/AgentContracts.cs`
  - `src/ServerGuard.Infrastructure/Agents/AgentRegistry.cs`
  - `src/ServerGuard.Agent/AgentWorker.cs`
  - `src/ServerGuard.Agent/Probes.cs`
  - `src/ServerGuard.Platform/Branches/BranchAdminService.cs` (allow the resync)
- Create: `src/ServerGuard.Core/Agents/TimeInfo.cs`
- Test: `tests/ServerGuard.Core.Tests/TimeSyncTests.cs`

**Interfaces (Produces):**
- `AgentReport.ClockUtc` (`DateTimeOffset?`), `AgentReport.TimeZoneId` (`string?`), `AgentReport.TimeSource` (`string?`)
- `ReportResponse` gets a trailing optional `string? TimeZoneId = null`
- `AgentCommandTypes.TimeResync = "time-resync"` (added to `All`)
- `AgentRegistry.TimeZoneId { get; set; }`, which is put into every ReportResponse
- `static class TimeInfo`:
  - `double? OffsetSeconds(DateTimeOffset? agentClock, DateTimeOffset received)`
  - `bool IsValidZone(string? id)`: true only when `TimeZoneInfo.FindSystemTimeZoneById` succeeds and the id is at most 64 chars of `[A-Za-z0-9 ()+.\-_]`

- [ ] **Tests:**
  - `Offset_is_null_without_agent_clock`
  - `Offset_is_agent_minus_received` (agent 90 s ahead → 90)
  - `Agent_rejects_unknown_timezone` ("Mars Standard Time" → false; `"Egypt Standard Time\" & calc"` → false; "Egypt Standard Time" → true)
- [ ] **Implement:** contracts, TimeInfo, and the registry passing TimeZoneId.
- [ ] **Agent:**
  - Every report: `ClockUtc` = UtcNow and `TimeZoneId` = `TimeZoneInfo.Local.Id`.
  - `TimeSource` comes from `w32tm /query /source`, refreshed together with the 15-minute status.
  - `HandleAsync`: if `response.TimeZoneId` is valid and differs from the local zone, run `tzutil /s <id>`, log it, and call `TimeZoneInfo.ClearCachedData()`.
  - `Probes.ExecuteAsync` `TimeResync`: `w32tm /config /syncfromflags:domhier /update`, then `w32tm /resync /force`, with both outputs joined.
- [ ] Run the tests and build.

### Task 3: TimeSync module (server, API, UI)
**Files:**
- Create: `src/ServerGuard.TimeSync/{ServerGuard.TimeSync.csproj, TimeSyncService.cs, TimeSyncModule.cs}`
- Create: `web/src/pages/TimeSync.tsx`
- Modify:
  - the registration files
  - `web/src/App.tsx`
  - `web/src/components/Layout.tsx` (nav `/time`, key `time`, perm `manageDomain`)
  - `web/src/api.ts`
  - `web/src/i18n.ts` (nav.time + `ts.*`)
  - `web/src/pages/Agents.tsx` (add `time-resync` to COMMANDS)
- Test: `tests/ServerGuard.Core.Tests/TimeSyncTests.cs`

**Interfaces (Produces):**
- `record TimeSyncSettings(string NtpServers, string? TimeZoneId, int MaxOffsetSeconds)`, with defaults `"time.windows.com,0x9"`, null, 120
- `record TimeDeviceRow(Guid Id, string MachineName, bool Online, double? OffsetSeconds, string? TimeZoneId, string? TimeSource, bool Drift, bool WrongZone)`
- `record TimeSyncOverview(TimeSyncSettings Settings, string? PdcEmulator, bool ThisServerIsPdc, string? PdcSource, IReadOnlyList<TimeDeviceRow> Devices, IReadOnlyList<string> Zones)`
- `TimeSyncService`:
  - `static string NormalizePeers(string? value)`:
    - entries are separated by space or comma; at most 5;
    - each entry is a host name (`[A-Za-z0-9.-]`, up to 253 chars) or an IP, with an optional `,0x1`..`,0x9` flag;
    - returns them space-joined;
    - throws `ArgumentException` otherwise.
  - `static IReadOnlyList<string[]> PdcCommands(string peers)`: the w32tm argument lists (config, then resync).
  - `Overview()`, `SaveAsync(TimeSyncSettings)`, `ApplyPdcAsync(ct)`, `int ResyncAll(string actor)` (online agents only), `void Resync(Guid id, string actor)`
- **On startup and after save,** the service sets `AgentRegistry.TimeZoneId` from the settings.
- **ApplyPdcAsync:**
  - Find the PDC via `domain.GetDomainInfoAsync`; if the DomainInfo record has no PDC, use `Get-ADDomain`'s `PDCEmulator`.
  - If it equals this machine's FQDN or name, run w32tm locally with Process (System32 path).
  - Otherwise run `Invoke-Command -ComputerName <pdc> -ScriptBlock { param($p) w32tm /config /manualpeerlist:$p /syncfromflags:manual /reliable:yes /update; w32tm /resync /rediscover } -ArgumentList <peers>`. The script block is a fixed string; the peers go as data.
  - Afterwards, read `w32tm /query /source` from the PDC into `PdcSource`.
- **Endpoints:**
  - `GET /api/timesync` (ManageDomain)
  - `PUT /api/gpo/timesync` (settings, audit `timesync.settings`)
  - `POST /api/gpo/timesync/pdc` (audit `timesync.pdc`)
  - `POST /api/timesync/resync` with body `{ ids?: Guid[] }` (null = all online; ManageDirectory, audit `timesync.resync`)

- [ ] **Tests:**
  - `Peers_accept_hosts_and_flags`: "time.windows.com,0x9 pool.ntp.org" → same; "a,b" → "a b"
  - `Peers_reject_injection`: "x\" & calc", "a;b", six entries, "" → throw
  - `Pdc_commands_are_fixed_verbs`: first = `["/config","/manualpeerlist:time.windows.com,0x9","/syncfromflags:manual","/reliable:yes","/update"]`
- [ ] Implement the service, module and registration; run the tests.
- [ ] **UI page:**
  - Settings card: NTP servers text field, time zone Autocomplete from `Zones`, max offset, Save, "Apply to PDC (<name>)".
  - Device table: name, offset (±s, red chip if Drift), zone (orange chip if WrongZone), source, per-row Resync.
  - "Resync all" button.
- [ ] Run tsc / eslint / vite build.

### Task 4: RemoteSupport module
**Files:**
- Create: `src/ServerGuard.RemoteSupport/{csproj, RemoteSupportService.cs, RemoteSupportModule.cs}`
- Create: `web/src/pages/RemoteSupport.tsx` (a card)
- Modify:
  - `web/src/pages/Helpdesk.tsx` (render the card for manageDomain)
  - `web/src/pages/Agents.tsx` (remote buttons in the device dialog)
  - `web/src/api.ts`, `web/src/i18n.ts` (`rs.*`)
  - the registration files
- Test: `tests/ServerGuard.Core.Tests/RemoteSupportTests.cs`

**Interfaces (Produces):**
- `record RemoteSupportRequest(string GroupDn, bool AllowRdp, bool AllowAssistance)`
- `record RemoteSupportOverview(bool Deployed, string? GroupDn, string? GroupName, bool AllowRdp, bool AllowAssistance, Guid? GpoId, DateTimeOffset? DeployedUtc)`
- `RemoteSupportService` (GpoName `"ServerGuard Remote Support"`):
  - `static IReadOnlyList<RegistrySetting> PolicySettings(string account, bool rdp, bool assistance)`:
    - Terminal Services key `HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services`.
    - With rdp: `fDenyTSConnections`=0, `UserAuthentication`=1.
    - With assistance: `fAllowUnsolicited`=1, `fAllowUnsolicitedFullControl`=1, and `RAUnsolicit` value `account`=`account`.
    - Firewall rules go under `HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules`, with value names `ServerGuard-RDP-TCP`, `ServerGuard-RA-Msra`, `ServerGuard-RA-Server`, `ServerGuard-RA-DCOM`.
    - Each rule is `v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|…|Name=…|`:
      - RDP: `LPort=3389`
      - Msra: `App=%SystemRoot%\system32\msra.exe`
      - Server: `App=%SystemRoot%\system32\raserver.exe`
      - DCOM: `LPort=135|App=%SystemRoot%\system32\svchost.exe|Svc=RpcSs`
  - `static string GroupsXml(string account, string sid, bool remove, DateTime changed)`:
    - Built-in "Remote Desktop Users" (S-1-5-32-555), action U.
    - Member action ADD, or REMOVE when `remove` is true.
    - `FilterWmi` with query `SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1`.
  - `static int NextMachineVersion(int current)`: low 16 bits + 1.
  - `Overview()`, `DeployAsync(req, ct)`, `RemoveAsync(ct)`.
  - **Deploy:**
    1. Resolve the group (SID, sAMAccountName); account = `NETBIOS\sam`.
    2. Find or create the GPO.
    3. `Remove-GPRegistryValue` on the managed keys (ignore "not found"), then `Set-GPRegistryValue` for each setting.
    4. If rdp: write `Machine\Preferences\Groups\Groups.xml`, merge the Groups extension `[{00000000-0000-0000-0000-000000000000}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}][{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}]` into `gPCMachineExtensionNames`, bump the machine version, and write GPT.INI.
    5. Link the GPO to the domain root.
  - **Remove:** remove the registry values; write Groups.xml with REMOVE if it was deployed with RDP.
- `GET /api/gpo/remote-support`, `PUT /api/gpo/remote-support`, `DELETE /api/gpo/remote-support` (ManageDomain). Audit `remote-support.deploy` / `remote-support.remove`.
- `GET /api/agents/{id}/rdp` (ManageDirectory): the .rdp file built by the existing `HelpdeskService.RdpFile`.
  - That class is in Governance. Move the pure function into a Core helper `RemoteFiles.Rdp(string computer)` and make HelpdeskService call it.

- [ ] **Tests:**
  - `Policy_settings_for_rdp_and_assistance`: both on → contains fDenyTSConnections=0, fAllowUnsolicited=1, the RAUnsolicit value, and 4 firewall rules; rdp only → no RA values and 1 firewall rule.
  - `Groups_xml_adds_member_with_wmi_filter`
  - `Groups_xml_remove_uses_REMOVE`
  - `Groups_xml_escapes_names` (account `CORP\دعم & IT` round-trips through XDocument.Parse)
  - `Machine_version_bumps_low_word`
- [ ] Implement, register, and run the tests.
- [ ] **UI:**
  - Helpdesk card: group (OuSelect-like group picker; reuse whatever Users/Groups pickers exist), two switches, Deploy/Remove with ConfirmDialog, status line.
  - Agents dialog: "Help with screen" copies `msra /offerra <name>` (CopyField). "Remote Desktop" links to `/api/agents/{id}/rdp`.
- [ ] Run tsc / eslint / vite build.

### Task 5: Docs and full verification
- [ ] **INSTALL.md:** a section "Time and date", "Remote support" and "Stop Windows Update", plus a note that the agent changed, so redeploy it.
- [ ] **Verify:**
  - `dotnet build ServerGuard.slnx -c Release` → 0 warnings.
  - `dotnet test` → all pass.
  - Web: tsc, eslint, and vite build are clean.
  - Browser preview: the Time page and the Helpdesk card render in Arabic.
