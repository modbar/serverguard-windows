# Agent: threat types, heavy programs and Windows repairs

Status: approved 2026-12-22. First two pieces of the agent roadmap (next: agent self-update, device isolation, local
admins, USB control, disk and battery health).

## Why

Branch PCs report only a count of Defender threats, so the admin cannot see what the threat is or how to handle it.
Employees' PCs also slow down from programs that eat CPU or RAM, full disks and common Windows faults; the admin wants
ServerGuard to relieve that: safe fixes automatically, risky ones on the admin's click.

## Piece 1: threat types from devices

- The agent's fixed status script also returns up to 10 active threats: Defender's name, severity, first detection
  time and first resource. Read-only; no new command.
- `DefenderStatus.Threats` (optional; older agents send none). Each `ActiveThreat` exposes `Category`, computed from
  the name with `ThreatCategories.Of`, so better classification needs no agent update.
- The "active threats" alert names the threats and their kinds.
- Device panel: an "Active threats" section listing each threat with its kind and the handling steps (the shared
  `ThreatGuide`, Defender group, active). An older agent shows a note that it must be updated to show types.

## Piece 2: heavy programs and Windows repairs (mixed: safe actions automatic, risky ones on click)

### Monitoring
- The agent measures CPU per program (between reports) and RAM, and reports the top 5 by each.
- A program above the CPU limit (default 80 %) for the time limit (default 10 minutes) is "heavy"; RAM above 90 % for
  the same time is "memory high". The agent reports both as current state; the server raises an alert with the
  program's name while it lasts.

### Automatic (safe) actions, each with an on/off switch and limits in a settings page (default on)
- **Lower priority** of a heavy program to Below normal. It is not closed; normal priority returns when it restarts.
- **Clean temp files** older than 7 days (Windows Temp and users' Temp) when the system drive has less than 10 % free.
- Never touched: system processes, Defender, ServerGuard, and an admin "never touch" list.
- Every automatic action is reported and kept in the device's log (last 50).

### On the admin's click (fixed commands, nothing the server sends is run as a script)
- **Close program** (process id + name, checked on the PC): the employee is told "IT will close X in 1 minute, save
  your work", then it is closed. Protected programs are refused.
- **Repair system files** (`DISM /RestoreHealth`, then `sfc /scannow`; builder's call: DISM first, since sfc repairs from the
  copy DISM fixes): runs in the background; result when done.
- **Repair Windows Update** (stop services, reset SoftwareDistribution and catroot2, start services).
- **Clean disk now** (same temp cleanup, ignoring the free-space limit).
- **Repair printing** (restart the Print Spooler, clear its queue).
- **Repair network** (flush DNS, renew DHCP addresses).
- Long repairs get a longer "no reply" window.

### Screens
- Device panel: a Performance section with the heaviest programs (CPU and RAM) and a Close button each, a Repair
  menu, and the automatic-actions log.
- Devices > Performance settings: switches and limits above, plus the never-touch list.

## Approaches considered

1. **Mixed (picked by the user):** safe actions automatic, risky ones on click.
2. All automatic: fastest, but could close a program with unsaved work.
3. All on click: safest, needs someone watching.

Delivery: the settings travel in the report response (like the activity policy); repairs are new fixed command verbs.

## Out of scope (later)

Blocking programs at startup (needs a startup-programs inventory first) and a cross-device "heaviest programs"
report. The new agent must be redeployed by hand until agent self-update exists.
