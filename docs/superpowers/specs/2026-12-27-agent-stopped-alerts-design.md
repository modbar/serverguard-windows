# Agent stopped alerts — design

## Intent
When the ServerGuard agent on a device stops reporting while the device is still on, someone (or malware) most likely
stopped or removed it to blind ServerGuard before doing damage. Today that device just shows as "offline" (warning),
the same as a PC that was shut down. ServerGuard must say clearly: the agent stopped and the device is still on. Same
for a protection being switched off on a device: Windows Firewall, Defender antivirus, Tamper Protection.

**Alerts only.** Nothing is done automatically (decided by the user). The alert links to the device page; existing
buttons (scan, isolate once the agent is back, block IP) stay manual.

## Goals
- A Critical alert "agent stopped while the device is on", backed by evidence the agent cannot fake by being silent:
  ZeroTier still sees the device, or the device's computer account still signs in to the domain (Kerberos 4769 on the DC),
  or the agent itself said its service was stopped while Windows kept running.
- It replaces the ordinary "offline" alert for that device, so one condition gives one alert.
- New alerts when a protection that was on is turned off: Firewall (any profile), Defender antivirus, Tamper Protection.
- A "pause alerts" switch per device for the admin's own maintenance (stopping the agent, reinstalling it).

## Non-goals / anti-goals
- No automatic isolation, blocking, or disabling of the computer account.
- No new evidence collectors on the network (no ping sweeps, no ARP scans): only data ServerGuard already reads.
- A device shut down normally, or rebooting into a long Windows Update install, must not raise "agent stopped".
- Org-wide states (Tamper Protection never enabled, firewall disabled by GPO on every PC) must not alert on every device:
  only a change from on to off alerts.

## Approaches
1. **Evidence from what ServerGuard already reads + a goodbye from the agent (picked).** ZeroTier member last-seen and
   domain Kerberos sign-ins prove the device is on; agent 1.23 sends a last message on stop saying shutdown or stop.
   Works for old agents through evidence; new agents give an instant, precise signal.
2. Evidence only (no agent change). Simpler, but cannot tell a long update-at-shutdown from a stopped agent, and is
   slower (domain sign-ins can be 90 minutes apart on the LAN).
3. A second watchdog service on each PC watching the agent. Stronger against a stop, but an attacker with admin rights
   stops both; more moving parts on every PC. Rejected.

## Design

### Agent (1.23.0)
- On stop the agent sends `POST api/agent/goodbye` `{ reason: "shutdown" | "stopped" }` (5 s timeout, best effort).
  Reason is "shutdown" when the service got the shutdown notification or Windows reports it is shutting down
  (`GetSystemMetrics(SM_SHUTTINGDOWN)`), otherwise "stopped".
- The status probe also reports the firewall profiles that are off, from the effective (Active) policy store:
  `FirewallOff: ["Domain","Private","Public"]` subset; null from older agents.

### Server
- **Agent record** keeps: `Goodbye (Reason, At)` cleared by the next report; `QuietUntilUtc`; last-known "was on" flags
  for firewall profiles, antivirus and Tamper Protection.
- **Evidence (`AgentLiveness`, singleton):**
  - Domain: SecurityMonitor feeds every 4769 whose account ends in `$`; `PC01$@CONTOSO.LOCAL` → `PC01`, newest time kept.
    Only available when ServerGuard runs on a DC (it reads the local Security log).
  - ZeroTier: a background loop every 2 minutes, only while some agent is silent, reads members of each ZeroTier
    network once and matches a member to an agent by an IP in the agent's last report, or by name = machine name;
    keeps the member's last-seen time. Only authorized members; a member named after another PC never matches by IP;
    the newest match wins.
- **Rule** (agent silent = no report for 10 minutes; checked in the monitoring loop). Silence counts from the later of the
  last report and server start + 10 minutes (agents back off up to 10 minutes while the server is down: a server restart
  or outage must not look like every agent stopping):
  - goodbye "stopped" → alert at once once silent 10 minutes (an agent update restarts within a minute).
  - goodbye "shutdown" at G → alert only if evidence after G + 60 minutes (the PC came back and the agent did not).
  - no goodbye (older agent, killed, uninstalled) → alert if evidence after last report + 10 minutes.
  - not while `QuietUntilUtc` is in the future; not for agents silent more than 7 days (same as offline).
  - Key `agent-stopped:{id}`, Critical, category security, title `{PC}: the ServerGuard agent stopped while the device is on`,
    detail says the evidence ("Seen on ZeroTier (Network) at 10:30", "Signed in to the domain at 10:25",
    "The agent service was stopped at 10:02 (not a shutdown)") and the last report time. Resolves when the agent reports.
  - While it is open the `offline:{id}` alert is not raised for that device.
- **Protection turned off** (on each report, compared with the "was on" flags):
  - `guard-fw:{id}` Critical "Windows Firewall turned off ({profiles})", `guard-av:{id}` Critical "Defender antivirus
    turned off", `guard-tamper:{id}` Warning "Tamper Protection turned off".
  - Open while the protection stays off; resolves when it is back on. A device that never had it on does not alert.
  - When antivirus is off the existing real-time protection alert is not raised too.
- **Pause:** `POST /api/agents/{id}/quiet { minutes }` (15–480; 0 ends it), ManageDirectory, audited `agent.quiet`.
  Pauses the agent-stopped, protection-off, offline and real-time-protection alerts of that device (builder's call: the
  admin's maintenance should not raise any of them). Shown on the device page with when it ends.

### Web (device page)
- "Pause alerts" button with 1 h / 4 h / 8 h, a banner "Alerts paused until 14:30 by mod" with "Resume alerts".
- Arabic and English strings.

## Left to the builder
- Exact placement of the button on the device page; the 2-minute ZeroTier loop may live with the live device watcher.
