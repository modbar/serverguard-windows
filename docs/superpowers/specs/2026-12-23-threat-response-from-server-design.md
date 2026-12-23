# Remove threats and isolate devices from ServerGuard: design

## Intent
Since 1.18 and 1.19, ServerGuard shows each threat on a device with its kind and the steps to handle it. The steps say "disconnect the device from the network" and "make sure Defender removed the threat", but the admin has to do those at the device. The user wants to do them from ServerGuard on the server, never from the user's PC: remove the threats, isolate an infected device, and lift the isolation once it is clean.

## Goals
- **Remove threats** on a device with an agent, and on the server itself.
- **Isolate a device** through its agent. The device can still reach the ServerGuard servers, so it can be scanned, cleaned and released from the program, but nothing else: not other PCs, not shares on other servers, not the internet.
- **Release isolation** from the program. A break-glass command on the PC itself for when the server is gone.
- Put the buttons next to the threat and its steps, so the admin acts from where they read.

## Non-goals
- Removing one named threat only. Defender's `Remove-MpThreat` removes all active threats; the button says so.
- Isolation from the Detections tab by IP. Detections come from IPs; isolation needs an agent. A later step can map the IP to the agent with KnownDevices.
- Any command that runs an arbitrary script: the agent keeps running fixed verbs only.

## Anti-goals
- An isolation that locks the device out of ServerGuard too, so it can never be released from the program.
- Isolation that disappears on reboot.

## Approaches
1. **Isolation by the agent through Windows Firewall (chosen by the user).** Default deny in both directions, allow only the ServerGuard servers and what the agent needs to reach them. It stops spread on the local network and keeps the device manageable. It needs an agent update.
2. Server-side containment only: block the IP on the server, remove it from ZeroTier, disable the account. No agent update, but the PC still reaches other PCs on its LAN and the internet, and the server can no longer send it commands.
3. Disable the network adapters. Rejected: the device can never be reached again from the program.

## Design

### Agent version
The new commands need agent 1.21.0 or later. The server refuses to queue them for an older agent with a clear message, and the UI disables the buttons and says "Update the agent on this device".

### New agent commands (fixed verbs)
- `defender-remove-threats`: runs `Remove-MpThreat`. It then lists what is still active with `Get-MpThreatDetection`, and the result says what was removed and what is left.
- `isolate`: the argument is the list of server IPs to allow, comma-separated. The server builds it from its own unicast addresses (LAN and ZeroTier) and the standby servers' addresses, minus loopback and link-local.
- `unisolate`: no argument.

### Isolation on the PC (agent)
1. **Refuse unless it is safe.** The server must send at least one IP; otherwise nothing changes.
2. **Build the allow list.**
   - The server IPs from the argument.
   - The IPs the agent's server URL and standby URLs resolve to now.
   - The PC's DNS servers. The agent needs name resolution, and in a domain these are the DCs.
   - The PC's DHCP servers, so the lease renews.
3. **Save the current state** to `isolation.json` in the agent's data folder (`%ProgramData%\ServerGuard Agent`): each profile's Enabled, DefaultInboundAction and DefaultOutboundAction, the names of the local firewall allow rules that are enabled, who asked, and when.
4. **Apply.**
   - Turn on all profiles with Block in both directions.
   - Disable the local allow rules that were saved.
   - Add the group `ServerGuard Isolation`:
     - allow outbound and inbound to the allow list;
     - allow outbound for `zerotier-one_x64.exe`, so ZeroTier can still reach the server;
     - allow outbound for the agent's own exe.
   - Rules set by Group Policy can't be disabled locally. They stay as they are, and the spec accepts that.
5. **Tell the user** with a bilingual message: the PC was isolated by IT because of a security threat, and they should not turn it off.
6. **Safety rollback.** If no report reaches any ServerGuard server in the 15 minutes after isolating, the agent undoes the isolation, logs why, and reports `isolate` as failed when it is back. This guards against a lockout caused by a wrong allow list. After the first successful report the isolation stays, through reboots too.
7. **Unisolate** restores the saved profile settings, re-enables the saved rules, removes the group and deletes the state file.
8. **Break-glass:** `ServerGuard.Agent.exe unisolate`, run by an admin on the PC, does the same.

### Reporting
`AgentReport.Isolation` is `IsolationState(bool Isolated, DateTimeOffset? Since, string? By, IReadOnlyList<string> Allowed)`, sent on every report.
- **Devices list:** a red "Isolated" chip.
- **Device page:** a red banner with Since and By, and a **Release isolation** button.

### Server
- `AgentCommandTypes` gains `RemoveThreats`, `Isolate` and `Unisolate`.
- `AgentFeatures.Supports(agentVersion, commandType)` decides which agent version can take a command.
- `POST /api/agents/{id}/isolate`:
  - builds the allow list on the server;
  - queues `isolate` and then a bilingual `message`;
  - audit: `agent.isolate`.
- `POST /api/agents/{id}/unisolate`, audit `agent.unisolate`. Remove threats uses the existing command endpoint, audit `agent.command.defender-remove-threats`.
- Server's own Defender: `POST /api/security/defender/remove-threats`. It runs `Remove-MpThreat` on the server and returns what is left. Audit: `security.defender.remove-threats`.
- Roles: the same as other agent commands (ManageDirectory). No second-admin approval: speed matters with ransomware and isolation can be undone. This is my call.

### UI
- **Device page, threats card.** Above the list: **Remove threats**, **Full scan** and **Isolate device**, each with a confirmation. Isolate is also offered under the steps of the ransomware, hacktool and credential-theft kinds. In RTL the buttons follow the page direction.
- **Device page when isolated.** The banner and the Release button. Isolate is replaced by "Isolated".
- **Security → Antivirus (server).** **Remove threats** next to the threats table.
- **Text.** en and ar strings.

## Left to the builder
- The exact PowerShell for saving and restoring rules.
- The exact allow-rule names.
- How the agent detects "running as a service".
