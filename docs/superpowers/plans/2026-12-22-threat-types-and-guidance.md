# Threat Types and Guidance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show each threat's type and short handling steps for detections and Defender threats, in Arabic and English.

**Architecture:** The server adds a `Category` to each Defender threat, parsed from the name by a tested Core helper. A shared web component `ThreatGuide` shows a type chip and a toggle with steps, using i18n text keyed by detection kind or Defender category.

**Tech Stack:** .NET 10 + xUnit, React + MUI 7, i18next.

**Spec:** `docs/superpowers/specs/2026-12-22-threat-types-and-guidance-design.md`

## Global Constraints

- Every type has a name and steps in both `en` and `ar` in `web/src/i18n.ts`; steps are one string separated by `\n`.
- Build 0 warnings; tsc, eslint, vite build clean. Do not commit.

## Review Focus

- Null or empty Defender name → category `other`, not a crash.
- Lower/odd casing (`trojan:win32/x`, `PUA:Win32/X`) → still classified.
- A trojan family named with Ransom (`Trojan:Win32/Ransom.A`) → `ransomware`.
- Unknown detection kind (a future one) → generic guide, no missing-key text on screen.
- Behavior-style names (`Behavior:Win32/X`) → `other`.

---

### Task 1: Defender threat category

**Files:**
- Create: `src/ServerGuard.Core/Security/ThreatCategories.cs`
- Modify: `src/ServerGuard.Infrastructure/Security/DefenderService.cs` (`ThreatInfo` gains last `string Category`)
- Test: `tests/ServerGuard.Core.Tests/DetectionTests.cs`

**Produces:** `public static class ThreatCategories { public static string Of(string? threatName); }` returning one of
`ransomware, trojan, stealer, backdoor, worm, virus, exploit, hacktool, pua, other`.

- [ ] Theory `Defender_threat_names_map_to_a_category` with rows:
  `Ransom:Win32/WannaCrypt`→ransomware, `Trojan:Win32/Ransom.A`→ransomware, `Trojan:Win32/Emotet`→trojan,
  `TrojanDownloader:Win32/X`→trojan, `TrojanSpy:Win32/X`→stealer, `PWS:Win32/X`→stealer, `Backdoor:Win32/X`→backdoor,
  `Worm:Win32/X`→worm, `Virus:DOS/X`→virus, `Exploit:Win32/X`→exploit, `HackTool:Win32/Mimikatz`→hacktool,
  `PUA:Win32/X`→pua, `PUADlcEnv:Win32/X`→pua, `Adware:Win32/X`→pua, `Behavior:Win32/X`→other, `trojan:win32/x`→trojan,
  null→other, ""→other.
- [ ] Run, fail; implement; run full suite.

### Task 2: Web guide

**Files:**
- Create: `web/src/components/ThreatGuide.tsx` — `export function ThreatGuide({ group, type, active }: { group: 'detection' | 'defender'; type: string; active?: boolean })`
- Modify: `web/src/api.ts` (`ThreatInfo.category: string`), `web/src/pages/Security.tsx` (Detections and Defender tables), `web/src/i18n.ts`.
- i18n: `guide.how`, `guide.hide`, `guide.actNow`, `guide.detection.<kind>.name|steps` for the 12 kinds plus `other`;
  `guide.defender.<category>.name|steps` for the 10 categories. Unknown type uses `other` (checked with `i18n.exists`).
- [ ] tsc, eslint, vite build clean.

### Task 3: Verify

- [ ] dotnet build/test. Preview `serverguard-http` with `artifacts/dev-data` backed up and restored; Arabic and English screenshots of both tables.
