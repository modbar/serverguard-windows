# Live event stream on the dashboard: design

**Why:** The admin wants the home page to be a central console: what happens on the domain and the branches shows up as it happens, without opening each page or refreshing.

**Approved by the admin:** "Approve, build it" for the design below (option: live stream of events first).

## Goals
- Events, as they happen:
  - **Security:** alerts opened/closed (detections, decoys, Defender threats, blocked IPs all raise alerts).
  - **Accounts:** failed sign-ins (grouped per user+address in one read), lockouts, new user, member added to a group, event log cleared.
  - **Devices:** device came online / went offline (agents).
  - **Admin actions:** every audit entry (who did what in ServerGuard).
- Dashboard top: one chip per branch (green/amber/red): online/total devices and its last event.
- Stream: time, kind icon+colour, device/user, branch, link to the page; critical lines carry the response buttons (device threat: full scan, remove threats, isolate; address: block) for people with the rights.
- Filters (branch, kind, severity), pause, full screen.
- Opening the page shows the last hour; a dropped connection resumes from the last event (no loss within the buffer).

## Non-goals
Map of branches; long-term storage (audit log and Security pages keep history); SNMP device events; successful sign-ins (too many; can be added later with a filter).

## Anti-goals
Employee activity (web, files) never enters the stream. People see only events of pages they may open: admin actions need the audit permission.

## Approaches
1. **Server pushes over Server-Sent Events from one in-memory feed (chosen).** Sources publish into `LiveFeed` (ring of 2000); `GET /api/live/events` streams with `id:` per event, resume by `Last-Event-ID`/`after`. Low latency, one connection per open page, works through the Vite proxy and Negotiate auth (same origin).
2. Page polls `/api/live?after=` every few seconds. Simpler but seconds of delay and load from every open page.
3. SignalR. Extra dependency for one-way traffic.

## Design
- `ServerGuard.Core/Monitoring/LiveEvents.cs`: `LiveEvent(Seq, At, Kind, Severity, Title, Detail, Device, User, Ip, AgentId, Branch, Link, Policy)`.
- `ServerGuard.Infrastructure/Monitoring/LiveFeed.cs`: `Publish`, `After(seq)`, `WaitAsync(seq, ct)`, branch resolver hook.
- Sources: `AlertService` (raise new / resolve), audit decorator, `SecurityMonitor` (account events), `LiveDeviceWatcher` (online/offline every 30 s; also refreshes device→branch map).
- `GET /api/live/events` (ViewDashboard) filters by each event's policy for the caller; `GET /api/live/branches`.
- Web: `pages/dashboard/LiveConsole.tsx` (branch strip, stream, filters, pause, full screen, buttons) placed under the KPI row.
