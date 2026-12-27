# Telegram threat buttons: implementation plan

**Spec:** docs/superpowers/specs/2026-12-27-telegram-threat-buttons-design.md

## Global constraints
- Callback data stays under 64 bytes: `t:<code>:<card id N>`.
- Old agents: no button for a command they cannot run (`AgentFeatures.Supports`).
- No real company data in tests (contoso, 10.147.17.x).

## Task 1: threat cards in the chat module
- `src/ServerGuard.ChatApprovals/ThreatCards.cs`: `ThreatButton(Code, Text)`, `ThreatResult(Ok, Text, FollowUp)`, `IThreatActions` (Buttons, CanAct, NeedsCode, OpenPath, RunAsync).
- `ChatApprovalService`: optional `AlertService? alerts, IThreatActions? threats`; state gets `Threats` cards; `SyncAsync` sends/closes cards; callbacks `t:` run actions or ask for the code; `_awaiting` carries the threat code; `ITelegramApi.EditAsync` takes buttons.
- `ChatApprovalSettings.ThreatButtons = true`.
- Tests (ChatApprovalTests): card to device admins only; remove runs and every copy shows who did it; isolate asks for the code (wrong code refused, right code runs, release button sent); resolved alert closes the cards and buttons refuse; 24 h expiry; Teams gets one card with Open.

## Task 2: API actions
- `src/ServerGuard.Api/Monitoring/ThreatChatActions.cs` implements `IThreatActions` over AgentRegistry, DecoyAccessLog, FirewallService, IAuditLog; isolation moved to `Isolation.QueueAsync` used by the endpoint too.
- Test: `ThreatChatActions.AgentButtons(version)` (old agent: scan only) and decoy IP → isolate when an agent owns the IP, else block.

## Task 3: settings switch in the web (Approvals > chat settings), en + ar; build, tests, lint.

## Review focus
1. A link without device rights must not get buttons or be able to press a forged callback.
2. A press after the alert resolved or 24 h later does nothing.
3. A wrong or replayed authenticator code never runs isolate/block.
4. Two admins pressing at once: both actions are queued and both shown (no lost edit).
5. Decoy access from the server itself (no IP / own IP) must not offer Block of the server.
