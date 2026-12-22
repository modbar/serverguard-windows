# Agent Threats, Performance and Repair Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Devices send threat names; the agent watches heavy programs, lowers their priority and cleans temp files on its own, and runs close-program and repair commands on the admin's click.

**Architecture:** New fields on the agent wire contracts in `ServerGuard.Core.Agents` (all optional, so old agents and servers keep working). Pure decision logic (`PerformanceWatch`, `ProtectedProcesses`, `TempCleaner` selection) lives in Core and is unit-tested; the agent only gathers samples and applies decisions. Settings travel in `ReportResponse.Performance`.

**Tech Stack:** .NET 10 + xUnit, React + MUI 7, i18next.

**Spec:** `docs/superpowers/specs/2026-12-22-agent-threats-performance-repair-design.md`

## Global Constraints

- Agent commands are fixed verbs; arguments are validated (close-program: `<pid>:<name>`, pid int, name `^[\w.\- ]{1,100}$`).
- New contract fields are optional with defaults; an older agent or server must deserialize without errors.
- Defaults: CPU 80 %, 10 minutes, RAM 90 %, free space 10 %, temp age 7 days, both automatic actions on.
- Build 0 warnings; tests, tsc, eslint, vite build clean. Do not commit.

## Review Focus

- A process that exits between samples → no crash, dropped from tracking.
- Process name in the never-touch list with different case or ".exe" suffix → still protected.
- close-program with a pid now owned by a different program name → refused.
- Temp cleanup hits a locked file → skipped, the rest continues, freed bytes reported.
- Older agent (no Threats, no Heavy) → UI shows counts and the "update agent" note, no errors.

---

### Task 1: Threat names from devices
- Core: `ActiveThreat(string Name, string? Severity, DateTimeOffset? Detected, string? Resource)` with `Category => ThreatCategories.Of(Name)`; `DefenderStatus` gains `IReadOnlyList<ActiveThreat>? Threats = null`.
- Agent `Probes.StatusScript` returns `list`; parse into `Threats` (max 10).
- Server alert text names threats; web device panel "Active threats" with `ThreatGuide`.
- Tests: `ActiveThreat_category_comes_from_the_name`; JSON round-trip of `DefenderStatus` without `threats` → `Threats == null`.

### Task 2: Performance watch (Core, tested)
- `PerformancePolicy(bool LowerPriority = true, int CpuPercent = 80, int Minutes = 10, int MemoryPercent = 90, bool CleanTemp = true, int FreePercent = 10, int TempAgeDays = 7, IReadOnlyList<string>? NeverTouch = null)`.
- `ProtectedProcesses.IsProtected(string name, IEnumerable<string>? neverTouch) -> bool`.
- `PerformanceWatch.Update(DateTimeOffset now, IReadOnlyList<ProcessSample> samples, double memoryPercent, PerformancePolicy p) -> PerformanceState` where `ProcessSample(int Pid, string Name, double CpuPercent, long MemoryBytes)`, `PerformanceState(IReadOnlyList<HeavyProcess> Heavy, DateTimeOffset? MemoryHighSince, IReadOnlyList<HeavyProcess> ToLower)`, `HeavyProcess(int Pid, string Name, double CpuPercent, DateTimeOffset Since, bool Lowered)`.
- Contracts: `ProcessMetric` gains `double CpuPercent = 0`; `AgentReport` gains `Heavy`, `MemoryHighSince`, `PerformanceActions` (`PerformanceAction(DateTimeOffset Time, string Kind, string Target, string Detail)`); `ReportResponse` gains `PerformancePolicy? Performance`.
- Tests: heavy only after the time limit; dip below resets; protected never in ToLower; lowered once; memory-high since.

### Task 3: Agent applies it
- CPU sampling by `TotalProcessorTime` delta; lower priority via `Process.PriorityClass = BelowNormal`; temp cleanup (`TempCleaner.Select(files, now, ageDays)` tested in Core); actions queued and sent with the next report.

### Task 4: Commands
- Verbs `close-program`, `repair-system`, `repair-windows-update`, `clean-disk`, `repair-printer`, `repair-network` in `AgentCommandTypes.All`; `CloseProgramArgument.TryParse` in Core (tested); `repair-system` runs in the background and reports when done; `CommandStatus` reply window 3 hours for `repair-system`.

### Task 5: Server and screens
- `PerformanceSettingsStore` (json `agents/performance.json`), `GET/PUT /api/agents/performance-settings`; response carries the policy; registry keeps the last 50 actions per agent; alerts for heavy programs and memory.
- Web: device panel Performance + Repair + log; settings dialog on Devices page; ar + en.

### Task 6: Verify
- dotnet build/test, tsc, eslint, vite build; preview with dev-data backed up and restored, Arabic and English.
