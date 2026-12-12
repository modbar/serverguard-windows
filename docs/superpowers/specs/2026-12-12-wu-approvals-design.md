# Windows Update: blocked, with IT-approved updates

## Why
The company wants Windows Update fully stopped on users' computers. IT decides which updates reach them, and users see nothing about updates.

## Problem with 1.12.0
The `windows-update-block` template points computers at a dummy WSUS (`127.0.0.1:8531`). It also sets `DisableWindowsUpdateAccess` and `DoNotConnectToWindowsUpdateInternetLocations`. With those settings, the agent's own Windows Update scan and install fail, so the dashboard can no longer install anything.

## Approaches
1. **Agent installs approved KBs (picked).** Keep the block. The agent searches Microsoft's Windows Update directly (`ServerSelection = 2`) when the computer has ServerGuard's block, and installs only the approved KBs.
2. **Real WSUS on the server.** Rejected. It needs tens of GB of disk, Microsoft has deprecated it, and it is heavy to run.

## Design

### Template (`windows-update-block`)
- **Kept:**
  - `NoAutoUpdate`=1
  - `UseWUServer`=1
  - `WUServer` and `WUStatusServer` = the dummy address
  - `SetDisableUXWUAccess`=1, which removes the "Check for updates" button
  - Drivers excluded
  - Defender `FallbackOrder`=MMPC
- **Set to 0 (policy explicitly disabled):** `DisableWindowsUpdateAccess` and `DoNotConnectToWindowsUpdateInternetLocations`. Setting them to 0 means re-applying the template to an existing GPO overwrites the old value of 1.
- **Added:**
  - `SetUpdateNotificationLevel`=1 and `UpdateNotificationLevel`=2: no update notifications, restart warnings included.
  - `AU\NoAutoRebootWithLoggedOnUsers`=1.

### Agent
- When `WUServer` is the ServerGuard dummy address, the scan and install scripts set `ServerSelection = 2`. Otherwise the default server is used (a company's real WSUS keeps working).
- Orders gain `Approved` (a list of KB numbers).
- After each sync, the agent installs the pending updates whose KB is approved:
  - It installs only those KBs.
  - It retries a KB at most once every 12 hours.
  - It never restarts the computer.
- KB numbers are validated against `^KB\d{4,8}$` before they are put into the script.

### Server (UpdatesService, Operations module)
- **Approvals:** stored in `operations/update-approvals.json` as `{Kb, Title, ApprovedBy, ApprovedUtc}`.
- **Endpoints** (ManageSecurity, audited as `updates.approve` / `updates.revoke`):
  - `POST /api/updates/approve` with `{kb, title}`
  - `POST /api/updates/revoke` with `{kb}`
- **Overview** gains `Catalog`: every KB pending on any computer, plus every approved KB. Each entry has `Kb`, `Title`, `Severity`, `Devices`, `Approved` and `ApprovedBy`.

### Web (Updates page)
- A new "Updates waiting for your approval" card lists the catalog with Approve and Revoke buttons. Approve asks for confirmation first.
- The block note on the Group Policy page explains the new behaviour.

## Not covered
- Updates without a KB number.
- Microsoft Update for other products (Office).
- Old agents (below 1.13) cannot scan behind the block until they are redeployed.

## Also in this change
The server now sends the time zone right after a service restart. Before, it was sent only after someone opened the Time page.
