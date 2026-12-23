# Hold auto-block for known devices: plan

Spec: docs/superpowers/specs/2026-12-22-hold-autoblock-known-devices-design.md

1. Core: `AutoBlockPolicy.Decide` + `BlockKnownDevices` setting + `Detection.Held/Device`. Tests first in `tests/ServerGuard.Core.Tests/AutoBlockPolicyTests.cs`: no suggestion -> None; AutoBlock off -> None; unknown -> Block; known and BlockKnown off -> Hold; known and BlockKnown on -> Block; null ip -> None.
2. SecurityMonitor.PollEventsAsync: resolve known device, apply decision, store held detections, alert text, audit `security.ip.autoblock.held`.
3. Web: api.ts types, Detections tab chip + Block button + ConfirmDialog, Settings switch, en/ar strings.
4. Verify: build 0 warnings, tests, tsc, eslint, vite build, preview EN/AR with a seeded held detection (dev-data backed up and restored).
