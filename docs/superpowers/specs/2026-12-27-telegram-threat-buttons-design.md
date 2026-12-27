# Act on threats from Telegram: design

**Why:** A ransomware hit at 2 a.m. keeps encrypting until someone opens ServerGuard. The admin wants the alert on their phone with buttons that act on it, while the decision stays theirs (no automatic isolation).

**Approved by the admin:** option A: buttons go to the private chat of each admin who linked Telegram (Approvals page) and may manage devices; the group/chat of Settings > Notifications keeps getting the plain text as today.

## Goals
- Agent threat alert (`defender-threat:{agentId}`) → card with **🧹 Remove threats**, **🔍 Full scan**, **🔒 Isolate** (isolate only when the agent is 1.21.0 or later), **🔗 Open**.
- Decoy alert (`canary:...`) → **🔒 Isolate** when the IP or user belongs to a device with an agent, otherwise **⛔ Block IP** when there is an IP; **🔗 Open**.
- Isolate and Block need the 6-digit authenticator code when "Require code" is on (same setting as approvals). Remove and scan need only the press.
- After an action every copy of the card is edited: "🔒 Isolated by ahmed at 02:14", so other admins see it was handled. After isolate the actor gets a message with **🔓 Release isolation**.
- Buttons work for 24 hours after the card was sent; when the alert resolves or the 24 hours pass the cards say so and buttons stop working.
- Everything audited under the actor's name with source `telegram:<id>`: same actions as the web (`agent.command.defender-remove-threats`, `agent.command.defender-full-scan`, `agent.isolate`, `agent.unisolate`, `security.ip.block`), detail ends "via Telegram".
- Teams (webhook, one-way) gets the alert text with an **Open in ServerGuard** button only.
- New setting on the Approvals > chat settings: "Send threat alerts with action buttons" (on by default, only matters when Telegram is on).

## Non-goals
Automatic response (later, idea 1). Other alert types. Teams buttons (needs a bot).

## Approaches
1. **Cards from open alerts, actions through an interface implemented by the API (chosen).** The chat module reads open alerts every sync (5 s), sends cards, and calls `IThreatActions` for the actual work, which reuses the web's isolate/block/command code. No new dependency from the chat module on the API.
2. Push from each alert site (SecurityMonitor, MonitoringService). Rejected: three places to change and the chat module would be called from security code.

## Design
- `ServerGuard.ChatApprovals/ThreatChat.cs`: state `chat/threats.json` (cards: id, alert key, sent time, messages, closed text). Callback data `t:<code>:<cardId N>` (< 64 bytes). Codes: `rm`, `scan`, `iso`, `uni`, `blk`.
- `IThreatActions` (chat module), implemented by `ThreatChatActions` in the API: `Handles(alert)`, `Buttons(alert)`, `CanAct(roles, code)` (agent commands: ManageDirectory; block: ManageSecurity, via `Policies.Matrix`), `NeedsCode(code)`, `OpenPath(alert)`, `RunAsync(alert, code, user, telegramId, ct) → text`.
- `ChatApprovalService`: the "waiting for code" memory holds either an approval or a threat action; callbacks starting `t:` go to ThreatChat; `SyncAsync` also syncs threat cards.
- The web's isolate logic moves to one helper used by both the endpoint and ThreatChatActions.
