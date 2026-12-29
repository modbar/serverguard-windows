# Branch distribution point — design

Date: 2026-12-29. Status: draft for approval (builder check done). Part 2, piece 1 of 3 (distribution point → remote Windows install → branch backup).

## Intent

Remote branches reach HQ over ZeroTier or a VPN. Today every download (Software Center packages, the reset kit's
installers) crosses that link once per PC. Part 2 adds remote Windows install, whose image is ~5 GB per PC: over the
link that is impractical. A **distribution point** is one always-on Windows PC in the branch, already running the
ServerGuard agent, that holds a copy of the files and serves them to the other PCs over the branch LAN.

Success: an admin marks one PC in a branch as its distribution point; overnight it fills itself from HQ; from then on
branch PCs download packages from it at LAN speed, and when it is off they fall back to HQ without anyone noticing.

## Goals

- Mark one agent PC per branch as the distribution point (DP), with: drive, space quota, sync window, sync speed limit.
- The DP pulls from HQ the files its branch needs, during the sync window, resumable, under the speed limit.
- Branch PCs download from the DP first, HQ second. Every file is still checked against the SHA-256 that HQ gives.
- Works for PCs that are **not domain members** (right after a reset, or a fresh Windows install), with no password
  handed out.
- The web shows the DP's state: files held vs wanted, space used, last sync, last error; an alert when it is off or
  failing.
- Built so part 2b (Windows images) only adds a new kind of content to the same list.

## Non-goals

- Windows images, WinPE and the install flow itself (part 2b). This design only makes sure an image fits as content.
- Branch backup (part 2c).
- PXE / network boot.
- More than one DP per branch, DP-to-DP replication, peer-to-peer between PCs.
- Serving devices outside the branch's subnets.

## Anti-goals (a failure even if it works)

- A file the DP serves is ever run without matching HQ's SHA-256.
- Anyone on the branch LAN can pull licensed installers from the DP without a ticket from HQ.
- The nightly sync saturates the ZeroTier link during working hours.
- A DP that is off, full or broken stops a PC from installing (fallback must always work).
- The DP fills its drive: it never goes past its quota and never below a safety floor of free space.

## Constraints

- .NET 10, agent is a Windows service (`net10.0-windows`), no new NuGet packages (agent has none for web serving).
- Agent and server versions: DP features need agent **1.26.0** on both the DP and the client PC (`MinDistributionPoint`).
  Older agents keep downloading from HQ as today.
- Real company data stays out of code, tests and docs (use contoso, 10.147.17.x).
- Storage is the existing JsonFile store; settings change under `Policies.ManageDomain`, like branches.

## Approaches considered

1. **The DP agent serves files over HTTPS itself (chosen).** Files are stored by SHA-256; a client gets from HQ a
   short-lived signed ticket and presents it to the DP. Works for non-member PCs, no passwords, no client setup.
   Cost: more of our own code (a small file server + sync), one firewall rule on the DP.
2. **SMB share on the DP.** Least code, but non-member PCs need a username/password to read it, so either a shared
   password goes to every PC or the share is open to the LAN. Rejected: breaks the "no password, ticket only" rule.
3. **Windows BranchCache.** Needs Enterprise/Education clients (branch PCs are mostly Pro) and has no status we can
   show. Rejected.

The user picked approach 1.

## Design

### Where the DP is set

On the branch (Join devices → Branches → edit branch), a **Distribution point** section:

- Device: one agent with a reported IP address in the branch's LAN subnets, agent ≥ 1.26.0, not a domain controller.
- The branch must list at least one LAN subnet (its own range, not a ZeroTier or VPN overlay range that other branches
  share); the dialog refuses to set a DP until it has one. *(builder-check call: overlay ranges would make the DP
  "in" every branch and open its port to the whole overlay.)*
- "In the branch" for the DP feature always means: one of the agent's **reported** IP addresses
  (`Last.IpAddresses`) is in a LAN subnet. The HQ-seen `LastIp` (often a ZeroTier IP) and join history are not used.
- Drive: a fixed local drive of that PC (list comes from its last report); the folder is `{drive}\ServerGuard-DP`.
- Quota (GB), default 100. Sync window, default 22:00–06:00 local time of the DP. Speed limit (Mbit/s), default 20,
  0 = unlimited. Port, default 8531.
- Remove: the DP deletes its folder and closes its port on the next check-in.

Stored on `Branch` as `DistributionPoint? Dp` (agent id, drive, quota, window, speed, port, ticket key protected with
SecretBox, the DP's certificate thumbprint once reported, state).

### What the DP holds ("wanted list")

HQ computes, per DP, an ordered list of content: `{sha256, size, kind, name}`.

- `kind = package`: the union, over the branch's agents, of what `SoftwareCatalog.ForComputerAsync` returns for each
  agent with its last-reported signed-in users; plus the reset kit's installers (AnyDesk, ZeroTier) whenever the branch
  has a DP. Recomputed at most once an hour per DP. *(builder-check call.)*
- Out of scope for this piece: security updates (their own design, which can add `kind = update` later), technician
  install-code files, agent self-updates and the agent installer that `first-boot.ps1` fetches. *(builder-check call:
  keeps this piece to the two download paths named below.)*
- Part 2b adds `kind = image`.
- Order: smallest-first among packages, so a short sync window still gets most installs local. If the list exceeds the
  quota, the tail is left out and shown as "doesn't fit".
- Files no longer on the list are deleted by the DP at the next sync.

### Sync (DP ← HQ)

- On each check-in the DP agent learns its DP settings. Inside the sync window it fetches the wanted list
  (`GET /api/agent/dp/contents`) and downloads what it lacks from a new HQ endpoint that serves content by SHA-256 with
  HTTP `Range` (`GET /api/agent/dp/content/{sha256}`), so a cut transfer resumes.
- Speed limit applied in the agent's copy loop (token bucket). Outside the window an unfinished download stops and
  resumes next window.
- Download to `{folder}\partial\{sha}`, verify SHA-256, then move to `{folder}\content\{sha}`. A mismatch deletes the
  file and counts as an error.
- Never write past the quota, and stop if the drive's free space would drop below 10 GB.
- The DP reports `{held: [sha], bytesUsed, freeBytes, lastSyncUtc, lastError}` after each pass
  (`POST /api/agent/dp/state`).

### Serving (DP → branch PCs)

- The DP agent runs an `HttpListener` (http.sys, built into Windows, no new package) on `https://+:{port}/sg-dp/`.
- Certificate: the agent creates a self-signed certificate in LocalMachine\My on first start as DP, binds it to the
  port (`netsh http add sslcert`), and reports the thumbprint to HQ. Clients pin that thumbprint; they don't need it
  trusted.
- Firewall: the agent adds one inbound rule for that port, limited to the branch's subnets (`remoteip`). Removed when
  the DP role is removed.
- Request: `GET /sg-dp/content/{sha256}` with header `X-SG-Ticket`. The ticket is
  `base64(agentId | sha256 | expiresUtc) + "." + HMAC-SHA256(ticketKey, that)`, issued by HQ, valid 6 hours. The DP has
  the ticket key (sent over its authenticated check-in). Wrong/expired ticket → 403, unknown file → 404. `Range`
  supported.
- At most 4 concurrent transfers; extra requests get 503 and the client falls back to HQ.

### Client side (branch PC)

- Where HQ hands a package to an agent (`AgentPackage`, reset kit manifest), it adds `Sources`: the DP first, when
  (a) the client's IP is in the branch's subnets, (b) the DP holds that SHA-256 per its last report, (c) the DP was seen
  in the last 30 minutes, (d) both agents ≥ 1.26.0. Each DP source carries the URL, the ticket and the thumbprint.
  The URL's host is the DP's reported IP in the same LAN subnet as the client.
- **Wait unless urgent (user's decision).** When a branch PC is in a branch with a working DP and needs a file the DP
  does not hold yet, HQ gives it no source at all for that package and reports it as "waiting for the distribution
  point"; it installs after the DP's next sync. The package (or one assignment) has an **Urgent** switch in the web:
  urgent packages get HQ as a source straight away, DP first if it already holds the file.
- "Working DP" = seen in the last 30 minutes and its last sync pass did not fail. A DP that is off or failing does not
  hold anyone back: its branch PCs get HQ as today. The reset kit's installers (AnyDesk, ZeroTier) count as urgent
  always, so a reset never stalls on the DP.
- Busy DP (503, more than 4 transfers): the client waits and retries the DP (1, 2, 4… up to 15 minutes); it does not
  go to HQ for that.
- Hard failure on the DP (can't connect within 5 seconds, 403/404, certificate mismatch, hash mismatch) → the client
  downloads from HQ as today and reports `dpFallback` with the reason (logged, counted on the DP card).
- The SHA-256 check after download is unchanged and is the real safety: the DP can serve wrong bytes, they never run.

### Web

- Branch edit dialog: the Distribution point section above.
- Branch card / row: DP name, status chip (Synced / Syncing x of y / Off / Error / Doesn't fit), space used of quota,
  last sync, fallbacks in the last 7 days.
- Arabic and English strings, RTL checked.

### Alerts

- DP not seen for 24 h while set as DP → warning on the branch.
- Sync failing (lastError set) on 3 passes in a row → warning.
- Wanted list larger than quota → info, once per change.

### Audit

`branch.dp.set`, `branch.dp.remove` with the branch and device names.

## Room for part 2b

Images become `kind = image` entries in the same wanted list, served by the same endpoint. The client side of the
remote install will ask for the image with the same `Sources` shape. Nothing in this design assumes the content is a
package.

## Left to the builder

- Class and file layout, inside the existing module pattern (Join for branch settings, Software for package lists).
- Exact JSON field names, as long as the shapes above hold.
- How the token bucket and range-resume are coded.
- Test layout, following ResetJoinTests / ResetJoinAgentTests.
