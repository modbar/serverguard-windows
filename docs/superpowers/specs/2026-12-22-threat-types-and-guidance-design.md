# Threat types and how to handle them

Status: approved 2026-12-22.

## Why

When a threat appears, the user wants to see what kind it is and what to do about it, inside ServerGuard, in Arabic or
English, without searching elsewhere.

## What exists

- Security > Detections: attack alerts from Windows events and ServerGuard's own traps (`Detection.Kind`: brute-force,
  password-spray, kerberoasting, account-lockout, log-cleared, privileged-group-change, service-installed,
  user-created, file-screen, ransomware-canary, integrity, honey-account). Shows the English title and detail only.
- Security > Antivirus: Defender threats (`ThreatInfo`) with Defender's raw name (`Type:Platform/Family`), severity,
  files and active/removed. The type is buried in the name.
- Branch devices report only a count of active threats (out of scope: needs an agent change).

## Design

- **Defender category** computed on the server from the threat name: `ThreatCategories.Of(name)` in
  `ServerGuard.Core.Security` returns one of ransomware, trojan, stealer, backdoor, worm, virus, exploit, hacktool,
  pua, other. "Ransom" anywhere in the name wins; otherwise the type before `:` decides
  (TrojanSpy/PWS/Spyware → stealer; PUA/Adware/BrowserModifier/SoftwareBundler/Program → pua). Sent as
  `ThreatInfo.Category`.
- **Guide** shared web component: a chip with the type's localized name, and a "How to handle it?" toggle that shows
  short numbered steps. Detections use `kind`; Defender threats use `category`. Unknown kinds fall back to a generic
  guide. An active Defender threat shows an "act now" warning.
- **Text** lives in `web/src/i18n.ts` (ar + en), one name and one steps list per type, so it is easy to edit.

## Approaches considered

1. **Guidance text in the web app, category computed on the server (picked):** text sits with the other UI strings
   in both languages; the parsing rule is unit-tested in C#.
2. Guidance sent by the server per item: duplicates translations in C# and the web app.
3. Category parsed in the web app: no web test runner in the project, so the rule would go untested.

## Left to the builder

Exact wording of steps, chip colours, layout of the toggle in each table.
