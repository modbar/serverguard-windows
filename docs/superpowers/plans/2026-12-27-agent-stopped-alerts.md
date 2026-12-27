# Agent Stopped Alerts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Critical alert when the agent stops while the device is still on; alerts when firewall, antivirus or Tamper
Protection is turned off; a per-device pause.

**Architecture:** Pure rule class in Infrastructure (`AgentStopRules`) fed by an `AgentLiveness` evidence store;
MonitoringService evaluates it each minute. Agent 1.23 adds a goodbye call and firewall state.

**Tech Stack:** .NET 10, xUnit, React + MUI.

**Spec:** docs/superpowers/specs/2026-12-27-agent-stopped-alerts-design.md

## Global Constraints
- Silent = 10 min without a report; offline window stays 5 min; 7-day cap as offline.
- Shutdown goodbye needs evidence after G + 60 min; no goodbye needs evidence after last report + 10 min.
- Quiet: 15–480 minutes, 0 ends; ManageDirectory; audit `agent.quiet`.
- Keys: `agent-stopped:{id}`, `guard-fw:{id}`, `guard-av:{id}`, `guard-tamper:{id}`.
- No real company data in tests (contoso, 10.147.17.x).

## Review Focus
- Agent update / reinstall (service stopped then started within a minute) must not alert.
- Long Windows Update at shutdown (network up 30+ min, goodbye "shutdown") must not alert.
- A device whose protection was never on must not alert; a device that turns it back on resolves.
- Kerberos account names in other forms (`PC01$`, `CONTOSO\PC01$`, lowercase) map to the same machine.
- ZeroTier member with no IP overlap but same name; ZeroTier API failing must not break monitoring.

---

### Task 1: Rules and evidence (server, tested)
**Files:** Create `src/ServerGuard.Infrastructure/Agents/AgentStopRules.cs`; modify `AgentRegistry.cs`
(Goodbye, QuietUntilUtc, protection flags, `Goodbye()`, `SetQuiet()`, flag update in `Accept`); modify `AgentContracts.cs`
(`AgentGoodbye(string Reason)`, `AgentReport.FirewallOff`); Test `tests/ServerGuard.Core.Tests/AgentStopTests.cs`.
- `AgentLiveness`: `SeenOnDomain(string account, DateTimeOffset at)`, `SeenOnZeroTier(Guid agentId, string network, DateTimeOffset at)`,
  `Evidence(Guid id, string machine) -> (DateTimeOffset At, string Text)?` newest.
- `AgentStopRules.Check(AgentRecord, evidence, now) -> string? detail` (null = no alert) per the spec rule.
- `AgentStopRules.Protections(AgentRecord) -> list of (Key suffix, Severity, Title)` from flags + last report.
- Tests: stopped goodbye alerts after 10 min, not before; update restart (report within 1 min) no alert; shutdown
  goodbye + evidence at G+30 no alert, G+70 alerts; no goodbye + evidence after +10 alerts, evidence before last report
  does not; quiet suppresses; account name forms; protections on→off alerts, never-on does not, back on resolves.

### Task 2: Wiring (server)
- MonitoringService: agent-stopped alerts (skip offline when raised), protection alerts, quiet, ResolveOthers for
  `agent-stopped:` and `guard-`; AV off skips RT alert.
- SecurityMonitor feeds 4769 `$` accounts to AgentLiveness. ZeroTier loop in LiveDeviceWatcher (every 2 min, only while
  some agent is silent, errors logged and skipped).
- Endpoints: `POST api/agent/goodbye` (agent auth like `/results`), `POST /api/agents/{id}/quiet` (ManageDirectory, audited).
  AgentSummary/agent detail exposes `quietUntil`, `quietBy`.

### Task 3: Agent 1.23
- Status probe: `fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ? { -not $_.Enabled } | % { "$($_.Name)" })` → `FirewallOff`.
- Custom `WindowsServiceLifetime` subclass records shutdown; on stop AgentWorker sends goodbye (5 s timeout).
- Version bump happens at release, not here.

### Task 4: Web
- Device page: pause button (1/4/8 h), banner with resume; api.ts; i18n en/ar.
- Checks: dotnet build 0 warnings, dotnet test, tsc, eslint, vite build; preview in ar and en.
