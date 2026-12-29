# Reset and join: reset a branch PC's Windows drive from the server, and have it come back on its own

Date: 2026-12-29 · Status: approved 2026-12-29

## Intent

PCs in remote branches have to be cleaned up and joined to the domain. Today someone has to be at the PC, reset
Windows by hand, go through the Windows setup screens, install AnyDesk and ZeroTier, and run the join tool. The user
wants to do all of it **from ServerGuard**: one button on the device page resets Windows on **C: only**
(other drives untouched), and the PC comes back **by itself** with AnyDesk and ZeroTier installed, joined to the
domain, with the ServerGuard agent running again. No one has to be at the PC.

This is part 1. Part 2 (later, not built here): installing a Windows image remotely through the domain, and branch
distribution points that keep a backup of the branch and serve installers to its PCs. Part 1 builds the "come-back
kit" so part 2 can use it again (see "Room for part 2").

## Decisions taken with the user

- The reset is **started from the server** (device page), on a PC that already runs the ServerGuard agent (the agent
  can be installed on a PC that is not yet in the domain). The same kit must also work when someone on site runs it.
- Before the reset, each user's **Desktop, Documents and Downloads** on C: are **copied to D:** under
  `D:\Before-Reset\<yyyy-MM-dd-HHmm>\<user>\`. If the PC has no second fixed drive, the dialog asks for an extra
  confirmation (the files will be lost).
- **AnyDesk is installed without an unattended-access password**: every remote connection has to be accepted by
  someone at the PC.
- A PC that is **not** in the domain comes back with the **branch's next name** (PREFIX-PC-NNNN), like the join tool
  names PCs today.
- A PC that is **already a domain member** comes back with **its own name and its own computer account**
  (`djoin /provision /reuse` on the existing account, which stays in its OU and groups; LAPS and BitLocker keys kept
  on the AD object stay linked). Its ServerGuard device page carries on under the same name.
- How it is built: **Windows' official push-button-reset extensibility** (approach 1 below).

## Goals

- Device page → **Reset and join** (SuperAdmin only) → dialog: branch, type the computer name to confirm → the reset
  runs, and the device page shows each step until the PC is back under its new name.
- Only the Windows drive is reset. D: and every other drive keep their data.
- After the reset: Windows setup screens skipped, AnyDesk installed, ZeroTier installed and joined to **one of the
  branch's ZeroTier networks** (from the branch settings, never hard-coded), joined to the domain, agent installed.
- Installers come **from the ServerGuard server** (the existing Software catalog). Nothing is downloaded from the
  internet by the kit.
- Works for HQ, LAN, VPN and ZeroTier branches; AnyDesk always.

ZeroTier *(my call)*: installed after the reset when the branch uses ZeroTier, or when the PC had ZeroTier before
(roaming branches). Network: the PC's current ZeroTier network if it is one of the branch's (identity kept → already
approved); otherwise the branch's first network with room, as the Join devices page picks today. The dialog's branch
picker defaults to the PC's current branch (subnet / join history) and may be changed.

## Non-goals

- Reinstalling Windows from an image, or fixing a PC whose Windows Recovery Environment is broken (part 2).
- Branch distribution points, branch backup (part 2).
- AnyDesk unattended password, AnyDesk licensing or AnyDesk account settings.
- Unlocking BitLocker data drives automatically after the reset.
- Resetting servers or domain controllers.
- Moving the user's files back after the reset.

## Anti-goals (failure even if it "works")

- Any drive other than the Windows drive being formatted or written to by the reset (the D: copy is the only write).
- A PC left at the Windows setup screens with no way in (no AnyDesk, no agent) because the kit failed silently:
  every failure before the reset must stop the reset; every failure after it must be reported when possible.
- The reset starting while the user copy is incomplete.
- A join secret that still works after it was used, or that works for another PC.
- A D: drive locked by BitLocker after the reset with no recovery key on the server.
- A domain password, ZeroTier API token or other server secret written to the PC.

## Approaches considered

| | How the PC comes back by itself | Trade-off |
|---|---|---|
| **1. Push-button-reset extensibility (picked)** | Agent stages a kit + `ResetConfig.xml` in `C:\Recovery\OEM` (kept by the reset), triggers the reset with the MDM bridge (`MDM_RemoteWipe.doWipeMethod`, the one Intune uses). After the image is applied, Windows runs our script, which drops an unattend file and a first-boot command into the new Windows | All our own code, offline (local recovery image), documented by Microsoft for OEMs. Fails if WinRE is broken, so it is checked first |
| 2. Provisioning package in `C:\Recovery\Customizations` | Windows re-applies `.ppkg` files after a reset | Built with Windows Configuration Designer (ADK download, manual rebuild per change); the server cannot generate it easily |
| 3. Wipe C: and apply a Windows image from the server | WinPE + DISM | Does not need WinRE, but it is part 2's job and means moving a Windows image over ZeroTier |

The user picked 1.

## Design

### Flow

```
Web: Reset and join (SuperAdmin, type name)  ──►  server: ResetJob (Requested), one-time join token
Agent picks command "reset-and-join"
  1. Checks           (fail → job Failed, nothing changed)
  2. Copy user folders to D:
  3. Stage kit in C:\Recovery\OEM\ServerGuard + ResetConfig.xml
  4. Report "Resetting", then MDM_RemoteWipe.doWipeMethod
--- Windows reset (WinRE): C: only ---
  5. FactoryReset_AfterImageApply / BasicReset_AfterImageApply script (in WinRE):
     copies unattend.xml → %TARGETOS%\Panther\unattend.xml,
     SetupComplete.cmd → %TARGETOS%\Setup\Scripts\, restores ZeroTier/AnyDesk identity files
  6. First boot, setup screens skipped, SetupComplete.cmd (SYSTEM):
     install ZeroTier (if any) → AnyDesk → ServerGuard.Join.exe --token … → domain join + agent → reboot
  7. Agent reports under the new name → job Completed; kit folder removed
```

### 1. Checks before anything changes (agent)

Refuse with a clear reason when any of these fail:
- Workstation (ProductType 1), not a server or DC; edition Pro / Enterprise / Education (Home cannot join a domain).
- WinRE enabled and its image present (`reagentc /info`: "Windows RE status: Enabled").
- The MDM bridge class `MDM_RemoteWipe` exists (`root\cimv2\mdm\dmmap`).
- Every BitLocker-protected **non-OS** fixed drive has a recovery key escrowed on the server (the BitLocker module's
  state); otherwise escrow first and refuse if that fails.
- Free space on D: ≥ size of the folders to copy + 1 GB; free space on C: ≥ kit size + 2 GB.
- The kit downloaded completely, SHA-256 matches the catalog, and every installer has a **Valid** Authenticode
  signature.
- No second fixed drive: allowed only if the dialog's extra confirmation was given (flag in the command argument).

### 2. User folders to D:

Target drive *(my call)*: D: when it is a fixed, non-removable NTFS volume that is unlocked and has room; otherwise
the first other fixed data volume that is. The dialog shows which drive was found (from the agent's last
inventory) and the agent re-checks. A BitLocker-locked data volume is not used.

For every profile under `C:\Users` (skip Default, Public, system profiles): Desktop, Documents, Downloads, using the
real folder paths from the profile's registry (`User Shell Folders`, expanded), so redirected folders are found.
`robocopy /E /R:1 /W:1 /XJ /COPY:DAT`. Cloud-only placeholder files (OneDrive "online-only") are skipped and counted.
Folders that are already on D: (redirected there) are not copied. Robocopy exit code ≥ 8 → stop, no reset. A summary
(files, size, skipped) goes into the job's log.

### 3. The kit

Server side, `GET /api/agents/{id}/reset-kit` (agent auth) returns a manifest; files are fetched from the Software
catalog's existing download endpoint. Staged at `C:\Recovery\OEM\ServerGuard\`:

```
manifest.json        steps, branch name, server URL, thumbprint, ZeroTier network ID(s), job id
ServerGuard.Join.exe from the server (same signed copy the Join devices page offers)
installers\          AnyDesk.exe, ZeroTier One.msi (from the catalog), + install args from the catalog
identity\            ZeroTier identity.public/secret + AnyDesk service.conf/system.conf (copied from the PC,
                     so the PC keeps the same ZeroTier node ID — already approved — and the same AnyDesk ID)
token                one-time join token (see 5)
unattend.xml         generated by the agent (see 4)
SetupComplete.cmd    runs first-boot.ps1
first-boot.ps1       the after-reset steps; writes its log to C:\Windows\Temp\ServerGuard-first-boot.log
```

`C:\Recovery\OEM\ResetConfig.xml` registers `after-image.cmd` for both `BasicReset_AfterImageApply` and
`FactoryReset_AfterImageApply`. If a `ResetConfig.xml` already exists (OEM image), the agent refuses rather than
overwrite it (rare on our PCs; can be revisited). ACL on `C:\Recovery\OEM\ServerGuard`: SYSTEM and Administrators only.

Which catalog packages go into the kit: a **Reset kit** card on the Join devices page lets the admin pick the
AnyDesk package and the ZeroTier package from the Software catalog (preselected by name if present). Without an
AnyDesk package the button is disabled with the reason; without a ZeroTier package it is disabled for branches that
use ZeroTier.

### 4. Skipping the setup screens

`unattend.xml` (oobeSystem pass): language, region, keyboard and time zone copied from the PC before the reset;
`HideEULAPage`, `HideOEMRegistrationScreen`, `HideOnlineAccountScreens`, `HideWirelessSetupInOOBE`,
`ProtectYourPC=3`, and one local administrator `SGSetup` with a random password (never leaves the PC, never shown;
the account is disabled by first-boot.ps1 once the domain join succeeds, and LAPS takes over the built-in admin as
today). No auto-logon: SetupComplete.cmd runs as SYSTEM before anyone signs in.

### 5. One-time join token

New on the server: `JoinToken` { Id, BranchId, JobId, ExpiresUtc (7 days), UsedUtc }, stored hashed.
`JoinRequest.Key` and `JoinCompletion.Key` accept either the branch key (today) or a token (`sgjt_` prefix). A token
is valid for its branch only and *(my call)* stays usable for retries until a **successful completion** is reported,
then dies; it also dies on expiry or when the job is cancelled. Retries reuse the existing "same PC gets the same
name again" logic. The agent enrollment key reaches the PC as it does for every join today *(my call: unchanged
behaviour, not a new exposure)*.

### 5b. Already-joined PCs

The job records `KeepName = true` and the PC's current name when the agent reports it is a domain member. The token
then makes `RequestAsync` provision **that name** with `reuse: true` and no OU move, instead of the branch's next
number (the branch's `NextNumber` is not advanced). The agent re-enrolls under the same machine name; the builder
checks how the agent registry treats a second enrollment for an existing machine name and makes it take over the
existing device record rather than creating a duplicate. While a job is in Resetting/Joining, the "agent stopped
while the device is on" alert is not raised for that device *(my call)*.

### 6. First boot (`first-boot.ps1`, SYSTEM)

1. Wait for network (up to 10 min).
2. ZeroTier (if the manifest has a network): restore the identity files into `C:\ProgramData\ZeroTier\One` before
   the install, install the MSI (`/qn`), join the network. Same node ID → already authorized; if not, the join tool's
   existing "wait for approval" step handles it.
3. AnyDesk: restore `service.conf`/`system.conf`, run the catalog's install args (default
   `--install "C:\Program Files (x86)\AnyDesk" --start-with-win --silent`).
4. **Agent first** *(my call: so a failed join can be retried from the server)*: install the ServerGuard agent
   from the kit (`install --server … --key … --thumbprint …`, the same enrollment the join tool does today). The
   agent reports under the PC's temporary name with the job id; the job moves to "Agent back".
5. `ServerGuard.Join.exe --server … --token … --thumbprint … [--zerotier NWID] --no-agent --quiet` — existing tool:
   joins, sets DNS, reports the join (the join record carries the job id).
6. Disable `SGSetup`, delete `C:\Recovery\OEM\ServerGuard` and `ResetConfig.xml`, reboot.

Each step retries (3×, 1 min apart). If the join still fails, the agent is already running: the device page offers
**Retry join** (new agent command that reruns step 5 from the kit, which stays in place until success). AnyDesk is
there as a second way in. The `SGSetup` password is not escrowed *(my call: the agent covers the retry)*.

Wi-Fi *(my call)*: the reset deletes Wi-Fi profiles, so the agent exports the PC's own Wi-Fi profiles
(`netsh wlan export profile key=clear`) into the kit and first boot imports them before waiting for the network.
Check before the reset: a wired connection is up, or at least one Wi-Fi profile with a key exists; otherwise refuse.
The exported files are deleted with the kit.

### 7. Server: job and status

`ResetJob` { Id, AgentId, OldName, BranchId, RequestedBy, State, Steps[], NewName, Times }. States:
Requested → Checking → CopyingFiles → StagingKit → Resetting → (agent silent) → Joining (join request with the token
seen) → Completed (agent reports under the new name) | Failed | Cancelled. Not back 3 hours after Resetting → alert
(existing alert channel, Telegram included): "PC was reset but has not come back: connect with AnyDesk / check on site".
Audit: who started it, the device, the result.

### 8. Web

- Device page, actions menu: **Reset and join** (SuperAdmin; hidden for servers/DCs). Dialog: branch picker, what
  will happen (C: only, folders copied to D:, AnyDesk/ZeroTier/join), extra checkbox when there is no D:, type the
  computer name to confirm.
- Device page: a "Reset and join" status card with the steps while a job is open, and a cancel button until
  Resetting.
- Join devices page: **Reset kit** card (package pickers) and a list of recent reset jobs.
- Arabic and English texts (RTL/LTR).

## Room for part 2

- The kit (manifest + first-boot.ps1 + token) is a "first-boot kit" with no dependency on how Windows got onto the
  disk: part 2's remote image install can drop the same kit into the new Windows.
- Installers are referenced by catalog package, and the manifest gives each a download URL; a branch distribution
  point later only changes which URL the server puts in the manifest.

## Risks and checks the builder must do

- **Lab test before release**, on a VM (not the user's PC): that `doWipeMethod` resets only the OS volume, that
  `ResetConfig.xml` scripts run for an MDM-started reset, and that `%TARGETOS%` points at the new Windows folder.
  If the MDM reset ignores the extensibility scripts, stop and come back to the user.
- Windows 10 22H2 and Windows 11 23H2/24H2.

## Left to the builder

File and class names, manifest format, how the steps are reported (reuse command results / a small endpoint), test
layout, exact robocopy and PowerShell, retry timings.
