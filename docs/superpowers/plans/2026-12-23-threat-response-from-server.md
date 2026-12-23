# Threat response from the server: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove threats and isolate or release devices from ServerGuard, through the agent, without touching the user's PC by hand.

**Architecture:** Three new fixed agent verbs. Isolation is a saved, reversible Windows Firewall default-deny with an allow list built on the server and completed by the agent. The agent reports its isolation state. The server gates the new verbs by agent version and exposes isolate, unisolate and remove-threats endpoints. The UI puts the buttons on the threats card.

**Tech Stack:** .NET 10 (Core, Agent, Api), xUnit, React + MUI + react-query + i18next.

**Spec:** docs/superpowers/specs/2026-12-23-threat-response-from-server-design.md

## Global Constraints
- The agent runs fixed verbs only: no script text from the server.
- The new verbs need agent 1.21.0 or later. Bump `Directory.Build.props` to 1.21.0 in the release step, not here.
- Use examples such as contoso and 10.147.17.x in tests and docs. No real company data.
- The done criteria come from the session brief:
  - build with 0 warnings and all tests passing;
  - tsc, eslint and vite build clean;
  - preview checked in EN and AR, with dev-data backed up and restored.
- Don't run isolate or unisolate on this PC. Test the agent logic through its pure parts.

## Review Focus
1. **Agent loses the server after isolating** (wrong allow list, proxy): the 15-minute rollback must restore the firewall exactly as it was.
2. **Isolate twice:** the second call must not overwrite the saved state with the isolated state. Restore must still bring back the original.
3. **Reboot while isolated:** the isolation stays, and the agent still reports `Isolated` after restart, read from the state file.
4. **Old agent:** the server refuses with "Update the agent", and the UI disables the buttons.
5. **Unisolate when not isolated:** a no-op that succeeds with "Not isolated", without touching the firewall.

---

### Task 1: Contracts and version gating (Core)
**Files:**
- Modify: `src/ServerGuard.Core/Agents/AgentContracts.cs`
- Test: `tests/ServerGuard.Core.Tests/ThreatResponseTests.cs`

**Interfaces (produces):**
- `AgentCommandTypes.RemoveThreats = "defender-remove-threats"`, `Isolate = "isolate"`, `Unisolate = "unisolate"`, all added to `All`.
- `record IsolationState(bool Isolated, DateTimeOffset? Since, string? By, IReadOnlyList<string> Allowed)`.
- `AgentReport.Isolation` (IsolationState?).
- `static class AgentFeatures`:
  - `bool Supports(string? agentVersion, string commandType)`: the three new verbs need 1.21.0 or later; everything else is always allowed.
  - `const string MinThreatResponse = "1.21.0"`.
- `static class IsolationAllowList`:
  - `IReadOnlyList<string> Build(IEnumerable<string> ips)`: valid IPs only; drops loopback, link-local (169.254/16, fe80::/10) and unspecified; strips `::ffff:`; removes duplicates; keeps the order.
  - `string Encode(IReadOnlyList<string>)` / `IReadOnlyList<string> Decode(string?)`: comma-separated.

- [ ] Write the tests:
  - `Supports(null, Isolate)` is false; `Supports("1.20.1", Isolate)` is false; `Supports("1.21.0", Isolate)` is true; `Supports("1.21.3-beta", RemoveThreats)` is true; `Supports("1.0.0", DefenderQuickScan)` is true.
  - `Build(["10.147.17.1","127.0.0.1","169.254.3.3","::ffff:10.147.17.1","fe80::1","bad","192.168.191.111"])` equals `["10.147.17.1","192.168.191.111"]`.
  - `Decode(Encode(x))` equals `x`; `Decode(null)` is empty.
  - `AgentCommandTypes.All` contains the three verbs.
- [ ] Run the tests and see them fail. Implement. Run them and see them pass.

### Task 2: Isolation logic in the agent
**Files:**
- Create: `src/ServerGuard.Agent/Security/Isolation.cs` (manager, does the I/O)
- Create: `src/ServerGuard.Agent/Security/IsolationScripts.cs` (pure)
- Test: `tests/ServerGuard.Core.Tests/IsolationScriptsTests.cs`

**Interfaces (produces):**
- `record IsolationSaved(IReadOnlyList<ProfileSetting> Profiles, IReadOnlyList<string> DisabledRules, DateTimeOffset Since, string? By, IReadOnlyList<string> Allowed)`.
- `record ProfileSetting(string Name, bool Enabled, string DefaultInbound, string DefaultOutbound)`.
- `IsolationScripts.Capture()`: a PowerShell string that outputs JSON with the profiles and the names of enabled local allow rules (`-PolicyStore PersistentStore`), excluding the group `ServerGuard Isolation`.
- `IsolationScripts.Apply(IReadOnlyList<string> allowed, IReadOnlyList<string> disableRules, string zeroTierExe, string agentExe)`:
  - turn on all profiles with Block/Block;
  - disable the listed rules by name, escaped;
  - add the group rules: allow in and out to `allowed`, allow out for ZeroTier and for the agent exe.
- `IsolationScripts.Restore(IsolationSaved s)`: set each profile back, re-enable the rules, remove the group.
- `IsolationScripts.Quote(string)`: a single-quoted PowerShell literal, with `'` doubled.
- `Isolation` (instance; state file `%ProgramData%\ServerGuard\Agent\isolation.json`):
  - `IsolationState Current()`;
  - `Task<CommandResult> IsolateAsync(AgentCommand, IReadOnlyList<string> serverUrls, CancellationToken)`;
  - `Task<CommandResult> UnisolateAsync(Guid commandId, CancellationToken)`;
  - `void ReportSucceeded()`;
  - `Task CheckRollbackAsync(CancellationToken)`: rolls back when isolated, no successful report yet, and 15 minutes have passed; it then queues a failed result for the isolate command.
- Allow list on the agent: `IsolationAllowList.Build(arg IPs + Dns.GetHostAddresses(server and standby hosts) + adapters' DnsAddresses + DhcpServerAddresses)`.

- [ ] Write the tests:
  - `Apply` contains `-DefaultOutboundAction Block`, `-DefaultInboundAction Block`, every allowed IP, `zerotier-one_x64.exe`, and the group name.
  - A rule name with `'` is escaped as `''`.
  - `Restore` turns each saved profile back to its saved values, re-enables each saved rule, and contains `Remove-NetFirewallRule -Group`.
  - Isolating twice keeps the first saved state. Test this with `IsolationStateFile` logic: Save when a state exists returns the existing one.
- [ ] Implement: run scripts with the agent's existing PowerShell runner (`Probes.RunAsync`). Refuse to isolate when the allow list is empty. Unisolate when not isolated returns success with "Not isolated".

### Task 3: Wire the agent
**Files:**
- Modify: `src/ServerGuard.Agent/Probes.cs` (RemoveThreats)
- Modify: `src/ServerGuard.Agent/AgentWorker.cs` (dispatch, ReportSucceeded and CheckRollbackAsync each loop, report Isolation)
- Modify: `src/ServerGuard.Agent/Program.cs` (`unisolate` CLI, needs admin, prints the result)

- [ ] RemoveThreats: run `Remove-MpThreat` and then `Get-MpThreatDetection | Where-Object { $_.ActionSuccess -ne $true }` to count what is left. The output is "Removed. N threat(s) left: names".
- [ ] Isolate and Unisolate go through `Isolation`. After a successful report, call `ReportSucceeded()`. Every loop, and when the report fails, call `CheckRollbackAsync`.
- [ ] Add help text for `unisolate`. Build the agent with 0 warnings.

### Task 4: Server endpoints
**Files:**
- Modify: `src/ServerGuard.Api/Endpoints/MonitoringEndpoints.cs`
- Modify: `src/ServerGuard.Infrastructure/Agents/AgentRegistry.cs` (expose Isolation, and agent version in the list and detail)
- Modify: `src/ServerGuard.Api/Endpoints/SecurityEndpoints.cs` and `src/ServerGuard.Infrastructure/Security/DefenderService.cs` (or wherever server Defender lives)

- [ ] When `/{id}/commands` queues a verb the agent can't take (`!AgentFeatures.Supports`), return 400 "Update the agent on this device (needs 1.21.0)".
- [ ] `POST /api/agents/{id}/isolate`:
  - allow list = `IsolationAllowList.Build(server unicast IPs + standby URL hosts resolved)`;
  - queue `isolate`, then `message` with the bilingual text;
  - audit `agent.isolate`;
  - return 400 when the allow list is empty.
- [ ] `POST /api/agents/{id}/unisolate`, audit `agent.unisolate`.
- [ ] `POST /api/security/defender/remove-threats`, audit `security.defender.remove-threats`.

### Task 5: UI
**Files:**
- Modify: `web/src/api.ts`, `web/src/pages/Agents.tsx`, `web/src/pages/Security.tsx`, `web/src/components/ThreatGuide.tsx` (optional `actions` slot), `web/src/i18n.ts`

- [ ] Types: `isolation` and `agentVersion` in the agent types.
- [ ] Threats card:
  - **Remove threats**, **Full scan** and **Isolate device**, each with a ConfirmDialog;
  - disabled with "Update the agent" when the version is below 1.21.0;
  - Isolate also in the ThreatGuide actions for ransomware, hacktool and password-stealer kinds.
- [ ] Isolated state:
  - a red banner on the device page with Since and By, and **Release isolation**;
  - a red "Isolated" chip in the device list.
- [ ] Security → Antivirus: **Remove threats** next to the threats table.
- [ ] Add en and ar strings.

### Task 6: Verify
- [ ] Run `dotnet build ServerGuard.slnx` (0 warnings) and `dotnet test ServerGuard.slnx`.
- [ ] Run tsc, eslint and vite build from `web/`.
- [ ] Preview at 5180 in EN and AR, with a seeded agent report: isolated and not isolated, threats present, old and new agent versions. Back up and restore dev-data. Don't click Isolate against this PC.
