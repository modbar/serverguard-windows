# Hold auto-block for known company devices: design

**Why:** A branch PC that failed its logon 10 times while joining the domain got its LAN IP auto-blocked for brute-force. The block also dropped its ZeroTier UDP traffic to the server, so the PC lost the server completely (ping over ZeroTier failed with peer latency -1). A user typing the wrong password must not cut a company device off the network.

**Goal:** When brute-force or password-spray comes from an IP that ServerGuard knows as a company device (the server's own IPs, AD computers, ZeroTier members, agents: `KnownDevices`), do not block it automatically. Raise the alert as before and say why it was not blocked. Let the admin block it with one click.

**Non-goals:** No change to what is detected or to severities. Decoy-account (honey) hits still block known devices: those accounts are never used by mistake. The whitelist keeps working as before (never blocked, no button).

## Approaches
1. **Hold for known devices, with a setting to turn it off (chosen).** Keeps protection against unknown IPs and lets the admin decide for company devices.
2. Add every known device to the whitelist automatically. Rejected: a compromised company PC could then never be blocked, not even by hand.
3. Shorter block for known devices. Rejected: it still cuts the device off for that time, which is the problem.

## Design
- `DetectionSettings.BlockKnownDevices` (default `false`). Settings tab switch: "Also block company devices automatically".
- `Detection` gains `Held` (bool) and `Device` (string?): set when the block was held.
- Pure decision `AutoBlockPolicy.Decide(blockSuggested, autoBlock, blockKnown, ip, known)` returns `Block`, `Hold` or `None`.
- SecurityMonitor resolves the IP through KnownDevices only when a block is suggested. On Hold, it stores the detection with Held/Device, adds a sentence to the alert detail, and audits `security.ip.autoblock.held`.
- Detections tab: a held row shows a chip "Not blocked: company device {device}" and a **Block IP** button with a confirmation dialog. The button uses the existing `POST /api/security/firewall/block` with the detection title as the reason (audited as before).
- en + ar strings.
