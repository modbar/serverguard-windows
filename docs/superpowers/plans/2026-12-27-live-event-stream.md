# Live event stream: implementation plan

**Spec:** docs/superpowers/specs/2026-12-27-live-event-stream-design.md

## Task 1: feed and sources (tests: LiveFeedTests)
- `LiveFeed`: ring 2000, seq increasing, `After(seq)` returns newer events, `WaitAsync` wakes on publish, `Recent(TimeSpan)`.
- `AlertService(..., LiveFeed? live = null)`: new alert / escalation / resolve publish (kind security, severity from alert, AgentId from `defender-threat:` key, Ip from Source when it is an address).
- `LiveAuditLog` decorator: every entry → kind admin (actor ServerGuard → system), policy ViewAudit.
- `LiveEvents.FromSecEvents(batch)`: 4625/4771 grouped by user+ip with count; 4740, 4720, 4728/4732/4756, 1102 (critical); others skipped.
- `LiveEvents.DeviceChanges(before, now)`: online/offline diff.
## Task 2: endpoint
- `LiveEvents.Visible(e, allowedPolicies)`; SSE endpoint sends backlog (last hour or after id) then waits; heartbeat comment every 20 s. `/api/live/branches`.
## Task 3: web console, en + ar.
## Review focus
1. A user without the audit permission never receives admin events (also on resume).
2. A burst of failed sign-ins becomes a few lines, not thousands.
3. A slow or closed browser does not block publishers (no per-client buffers growing without limit).
4. Resume after a dropped connection: no duplicates, no gap inside the buffer.
5. RTL: times, IPs and device names read left-to-right inside Arabic lines.
