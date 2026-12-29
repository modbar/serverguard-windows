# Remote Windows install: put a fresh Windows on a branch PC that still boots, and have it come back joined

Date: 2026-12-29 · Status: approved 2026-12-29

## Intent

Part 1 ("Reset and join") resets Windows from the copy that is already on the PC. That cannot help two kinds of
branch PC, and Part 1 refuses both:

- **Windows Home.** A reset brings Home back, and Home cannot join a domain.
- **A broken Windows**: Windows RE turned off or missing, or a recovery image that will not reset.

The user wants ServerGuard to fix these PCs **from the server**, with no one at the PC. One button on the device
page installs a **fresh Windows from a Microsoft ISO kept on the server**, on **C: only**. The PC then comes back on
its own exactly as after Part 1: AnyDesk, ZeroTier, the agent, and joined to the domain.

The PC must still start its current Windows and run the ServerGuard agent. A PC that does not boot at all is out of
scope (see Non-goals).

## Decisions taken with the user

- **Why:** fix PCs that Reset cannot: Home edition, or a broken Windows / Windows RE. A plain Microsoft ISO is
  enough. No company "golden image", and no pinning every PC to one Windows version.
- **How (approach 1 below):** the agent shrinks C: to make a **temporary partition** and puts a small Windows setup
  environment (WinPE, from the same ISO) and the Windows image in it. The PC restarts once into WinPE, which formats
  the Windows partition only, applies the new Windows, and drops in Part 1's first-boot kit. The temporary partition
  is then removed and C: grows back.
- **Licence:** one MAK / volume key, set once on the image, used by every PC. Retail keys (one PC each) are not
  supported.
- Everything after the new Windows starts is **Part 1's flow, unchanged**: setup screens skipped, Wi-Fi, ZeroTier,
  AnyDesk, agent, domain join, same name for a PC that was a member, the branch's next name otherwise.

## Goals

- **Join devices → Reset kit**, a new "Windows image" part:
  - Upload a Microsoft Windows ISO once.
  - Pick the edition from those inside it (for example "Windows 11 Pro").
  - Optionally give **one** Pro licence key for all PCs (a MAK / volume key). Without one, the new Windows installs
    and joins but stays unactivated, and the page says so. A Home PC has no Pro licence of its own.
- **Device page → Install fresh Windows and join** (SuperAdmin only), next to "Reset and join". The dialog looks
  the same:
  - branch;
  - the computer name typed to confirm;
  - C: will be erased; other drives kept; Desktop, Documents and Downloads copied to D: first.

  When Part 1 refuses a PC for Home edition or Windows RE, its dialog points to this button.
- Only the Windows partition is erased. D: and other drives keep their data, and so do the EFI and recovery
  partitions (the recovery partition is not refreshed).
- **If anything goes wrong before the Windows partition is formatted**:
  - the PC starts its old Windows again;
  - the agent removes the temporary partition and grows C: back;
  - the job is marked failed, with the reason.
- The ~5 GB image crosses the branch link **once** when the branch has a distribution point: it becomes a
  `kind = image` entry on the DP's wanted list, as that design planned. With no DP, the PC downloads from HQ.
- Arabic and English texts (RTL/LTR), audit, and the step list on the device page, like Part 1.

## Non-goals

- PCs that do not start their current Windows. That needs someone on site with a USB stick, or network boot
  (PXE/WDS), which needs a server in each branch and firmware changes.
- Company images with apps baked in; choosing a Windows version per branch; keeping installed apps.
- Servers and domain controllers (refused, as in Part 1). ARM PCs (x64 only).
- Disks that are not plain partitions: dynamic disks, Storage Spaces, software RAID. These are refused.
- Activating Windows without a licence: ServerGuard only uses a key the admin gives.

## Anti-goals (a failure even if it "works")

- Formatting anything other than the Windows partition it was told to format.
- A PC left unbootable because of a failure that happened **before** the format. Every step before the format must
  be undoable, and must be undone on failure.
- Moving the image across the branch link by day for every PC when a DP exists.

## Approaches

| Approach | How | Trade-off |
|---|---|---|
| **1. Temporary partition + WinPE (picked)** | Shrink C:, create a temporary partition holding WinPE (`boot.wim`, `boot.sdi`) and a one-edition `install.wim`; add a ramdisk boot entry for **one boot only** (`bcdedit /bootsequence`); WinPE formats C:, runs `dism /apply-image`, `bcdboot`, adds drivers and the kit, removes the temporary partition and grows C: | Needs no D:, which matters because most Home PCs are single-drive laptops. It does not depend on the old Windows once WinPE starts, so it works with a broken Windows, and changing Home to Pro is just which edition is applied. Shrinking C: can fail on a full or badly fragmented disk; that is checked before anything changes |
| 2. Windows Setup from the ISO (`setup.exe /auto clean /unattend`) | Run Microsoft's installer inside the old Windows | Official and simpler, but it runs inside the broken Windows it is meant to replace. Home → Pro is not reliable, and there is less control over the kit step |
| 3. Network boot (PXE/WDS) | Boot the PC from the network into WinPE | Needs a WDS server per branch and changes to the boot order in firmware, which needs someone at the PC |

## Flow

```
Admin, once: Reset kit → upload ISO → server extracts boot.wim (+ our scripts), boot.sdi, the chosen edition → image ready
Web: Install fresh Windows and join (SuperAdmin, type name) → server: ResetJob with Mode = "image", one-time join token
Agent picks command "image-and-join"
  1. Checks                        (fail → job Failed, nothing changed)
  2. Copy user folders to D:       (Part 1's code; no D: → only with the extra confirmation, files lost)
  3. Get the image                 (DP first, else HQ; resumable; verified by SHA-256)  — state "downloading-image"
     Order inside 3: shrink C: → create the temporary partition → download into it → verify
  4. Stage                         drivers exported from this PC, job file, Part 1's kit → temporary partition
  5. Ramdisk boot entry, one-time boot, report "installing", restart
--- WinPE (no network needed) ---
  6. Find the temporary partition by label + job id, the target by the recorded disk/partition/offset/size/GUID; refuse on any mismatch
  7. Format the Windows partition, dism /apply-image, bcdboot, dism /add-driver, Part 1's after-image step, set the edition key
  8. Remove the temporary partition, grow the Windows partition, remove the ramdisk entry, restart
--- New Windows: Part 1 from its first boot (SetupComplete → first-boot.ps1), unchanged ---
  9. Agent back → joining → completed; licence key applied by first-boot.ps1 when given
```

## Server side

### The image

- **Upload.** The ISO is uploaded with a raw-body upload, like large packages. It is stored under the data directory
  in `windows-image\`.
- **Extraction.** The server runs as SYSTEM on Windows Server and does this:
  1. Mount the ISO (`Mount-DiskImage`).
  2. List the editions (`Get-WindowsImage` on `sources\install.wim` or `install.esd`).
  3. After the admin picks one, export that edition alone to `install.wim` (`Export-WindowsImage`, which also turns an
     `.esd` into a `.wim`).
  4. Copy `boot\boot.sdi`.
  5. Copy `sources\boot.wim`, keep index 1 (WinPE), and add our WinPE scripts to it
     (`Mount-WindowsImage` / `Dismount-WindowsImage -Save`).
  6. Unmount the ISO.
  7. Delete the ISO once all of this succeeds (it is ~6 GB and no longer needed).
- **Image record**, kept in its own JSON file: ISO name, edition name and index, Windows version and build,
  language, architecture, and each file's size and SHA-256. Also the licence key, sealed with SecretBox, and who set
  it and when.
- **Errors.** Extraction runs in the background, and the card shows its progress. If the ISO is not a Windows ISO,
  is not x64, or has no `boot.wim`, it is refused with the reason.

### Distribution

- The three files are `kind = image` content.
- A branch's wanted list includes them when the branch has a DP **and** an image is set. Images go after packages,
  so packages fill the quota first, and an image that does not fit is reported like any other file that does not fit.
- HQ's `FileOf(sha)` also finds image files.
- The client rule follows the DP's "wait unless urgent" rule:
  - **Working DP that holds the files:** the client downloads from the DP.
  - **Working DP that will fetch them (planned):** the job waits in "downloading-image", shown as "waiting for the
    distribution point", with the same 36 h limit.
  - **Otherwise:** HQ.
  - **"Download from HQ now"** is a checkbox in the dialog, the image's version of "urgent".

### Job

- Part 1's `ResetJob` gains `Mode` (`reset` | `image`), stored and shown. A missing value means `reset`.
- New states, in this order: `requested, checking, copying-files, downloading-image, preparing-disk, staging-kit,
  installing, agent-back, joining, completed` (and failed / cancelled).
- **Cancel** is allowed until `installing`. The agent then undoes the temporary partition.
- **Waiting limits:** a job not in `installing` within 7 days is failed. The "didn't come back" alert fires 3 h
  after `installing`, as in Part 1.
- **Endpoints**, reusing Part 1's pattern:
  - `POST /api/agents/{id}/image-and-join`
  - the image manifest in the existing reset-kit endpoint (adds `Image: {files with Sources, edition index, key}`)
  - `PUT /api/join/reset-kit/image` (upload)
  - `POST …/image/edition`
  - `PUT …/image/key`
  - `DELETE …/image`
- **Audit:** `windows.image.upload`, `windows.image.edition`, `windows.image.key` (no key in the text),
  `windows.image.delete`, `device.image-and-join`.

## Agent side (1.27.0)

`AgentFeatures.MinImageInstall = "1.27.0"`. The button is disabled with a hint on older agents.

### 1. Checks (refuse with a reason; nothing changed)

- Workstation; x64; not a DC. Home edition is **allowed** here; that is the point.
- The OS disk is a basic GPT or MBR disk, and C: is a plain partition on it.
- **Room on the disk:**
  - On MBR, there is room for another partition: fewer than 4 primaries, or an extended partition. Otherwise refuse.
  - C: can shrink by at least the image size + 1 GB (`Get-PartitionSupportedSize`).
  - C: keeps at least 10 GB free afterwards.
- Firmware type, UEFI or legacy BIOS, is recorded; it decides the ramdisk loader path.
- **Data drives:** every BitLocker-protected **data** drive has its key escrowed, as in Part 1.
- **C: encrypted** (BitLocker, or device encryption on Home laptops) is allowed *(my call)*:
  - Before the boot entry is added, the agent runs `Suspend-BitLocker -MountPoint C: -RebootCount 2`. The one-time
    WinPE boot and a fallback start of the old Windows then do not ask for the recovery key.
  - The undo path runs `Resume-BitLocker`.
  - WinPE never reads C: (it may be locked there). It identifies the target only by what `job.json` records: the
    disk number, the partition number, the partition's offset and size, and on GPT the partition GUID.
- **MBR / legacy BIOS where C: is also the active system partition** (no separate "System Reserved" or EFI
  partition) is refused *(my call)*. Formatting C: would erase the boot manager, so a failure after the format could
  not even start WinPE again. Modern Home laptops are UEFI/GPT, so this is rare.
- **Windows 11 hardware check.** If the image is Windows 11 and the PC lacks TPM 2.0 or Secure Boot capability, the
  dialog shows a warning and an extra confirmation. Windows still installs, but Microsoft does not support it on that
  PC. This is not a refusal *(my call)*.
- **Storage driver:**
  - Export the PC's drivers (`pnputil /export-driver *`) in step 4.
  - WinPE loads the storage-class ones with `drvload` before it looks for disks.
  - If WinPE still cannot see the Windows partition, it does nothing and restarts into the old Windows, and the job
    fails with "storage driver".
  - The one-time boot makes this safe.

### 3. Download

- The files go into the temporary partition. It is created at the start of step 3, sized for the image + drivers +
  1 GB, labelled `SGIMAGE`, NTFS, and given no drive letter except while the agent writes to it.
- **Resume:** the download is resumable (HTTP Range), from the DP or HQ, using Part 1's `SourceDownloader` and the
  DP's `Range` support. Each file's SHA-256 is checked.
- **Retries and errors:** a DP that is busy is retried as for packages. Any failure undoes the partition and fails
  the job.

### 4. Stage (onto the temporary partition)

- `sources\boot.wim`, `boot\boot.sdi`, `install.wim`
- `drivers\` (exported)
- `job.json`, with:
  - the job id;
  - the target disk number, partition number and partition size;
  - the volume serial of C:;
  - the firmware type;
  - the edition index;
  - the generic setup key for the edition (Microsoft's published one, so the right edition is chosen).
- `kit\`: Part 1's kit as built today (manifest, first-boot.ps1, unattend.xml, SetupComplete.cmd, installers,
  identity, Wi-Fi, token).
- No marker file on C:, because C: may be BitLocker-locked in WinPE. WinPE formats a partition only when the disk
  number, partition number, offset, size and (GPT) partition GUID all match `job.json`. Any mismatch → no format,
  restart into the old Windows.

### 5. Boot entry

- **Entries:** `bcdedit` creates a `{ramdiskoptions}` entry pointing to `[SGIMAGE]\boot\boot.sdi`, and an OS loader
  for `ramdisk=[SGIMAGE]\sources\boot.wim` (`winload.efi` or `winload.exe`).
- **One boot only:** `bcdedit /bootsequence` uses it for the next start only. The default stays the old Windows.
- **Restart:** the agent reports `installing` and restarts after 30 s, asking the server once more first, as Part 1
  does before the wipe.

### WinPE scripts (baked into boot.wim on the server)

- **Start:** `startnet.cmd` runs `wpeinit`, then `sg-install.cmd` from the temporary partition. The partition is
  found by its label and the `job.json` id.
- **Steps:**
  1. Load storage drivers.
  2. Check the target: disk, partition number, offset, size and (GPT) partition GUID. Then quick-format NTFS with
     label "Windows" *(this is the point of no return)*.
  3. Apply: `dism /apply-image /index:1`.
  4. Make it bootable: `bcdboot W:\Windows`, with `/f UEFI` or `/f BIOS` from `job.json`.
  5. Add the exported drivers: `dism /image:W:\ /add-driver /recurse`, so the network and Wi-Fi drivers are there for
     the first boot.
  6. Run Part 1's `after-image.cmd`, with `TARGETOS` and `TARGETOSDRIVE` set to the new Windows. Copy the kit to
     `W:\Recovery\OEM\ServerGuard` first, so `first-boot.ps1` finds it where it always does.
  7. Write the generic edition key into the unattend's `ProductKey`.
  8. `diskpart`: delete the temporary partition and extend the Windows partition.
  9. `bcdedit`: delete the ramdisk entries.
  10. `wpeutil reboot`.
- **Log:** `W:\Windows\Temp\ServerGuard-image.log`, and the temporary partition until it is deleted.
- **Failure after the format:**
  - Keep the temporary partition.
  - Make the WinPE entry the **default**, so the next start tries the apply again, once.
  - Write the error to the log.
  - The 3-hour "didn't come back" alert brings a person in, as in Part 1.

### Language *(my call)*

The ISO's language may differ from the PC's.
- The new Windows uses the **image's** language for its menus.
- Region, keyboard and time zone come from the PC, as Part 1's `unattend.xml` already copies them.
- The dialog shows the image's language.
- Part 1's kit adds its local account to Administrators by the group's SID (`S-1-5-32-544`), not by its localised
  name, so the kit works whatever the image's language. This is a small change to Part 1's code, and Part 1 gains it
  too.

### After the new Windows starts

- `first-boot.ps1` from Part 1. It gains one step: if `first-boot.json` has a licence key,
  `slmgr /ipk <key>` then `/ato` after the domain join. The key is removed with the kit.
- The job moves to `agent-back` / `joining` / `completed` exactly as in Part 1.

## UI

- **Join devices → Reset kit:** a Windows image card.
  - Upload, with progress.
  - Extraction progress.
  - Edition picker.
  - Image details: version, build, language, size.
  - Licence key field, set or replace only, never shown again.
  - Delete.
- **Device page:**
  - Button "Install fresh Windows and join".
  - The dialog: branch, confirm name, the no-D: confirmation, the Windows 11 hardware warning, and "download from HQ
    now" when a DP exists.
  - The same status card as Part 1, with the new steps.
- **Device page, Reset and join:** when the PC is refused for Home or Windows RE, it says "Use Install fresh Windows
  and join".

## Risks and checks the builder must do (lab, VM only)

- **Ramdisk boot:** the ramdisk BCD entry boots WinPE from a partition on **both** UEFI (Secure Boot on) and legacy
  BIOS VMs.
- **One-time boot:** `/bootsequence` falls back to the old Windows when WinPE is made to fail before the format.
- **Partitions:** shrink, create, delete and extend on GPT and MBR. On an MBR disk with 3 primaries plus a recovery
  partition, the check refuses.
- **Old boot entries:** `bcdboot` leaves no stale entry pointing to the old Windows.
- **Home to Pro:** a Home VM comes back as Pro, joined, with the same ZeroTier/AnyDesk IDs.
- **Missing storage driver:** WinPE without the storage driver restarts into the old Windows, and the job fails
  cleanly.
- **Real hardware:** the exported Wi-Fi and network drivers make the network work at first boot. Test on one real
  laptop after the VMs.

- **BitLocker on C:** with C: encrypted, the suspend lets WinPE start, and a WinPE that fails before the format
  falls back to the old Windows without asking for the recovery key.
- **Language:** an English ISO on an Arabic PC still skips the setup screens and adds `SGSetup` to Administrators.

## Room for later

- Branch backup (Part 3) can reuse the temporary-partition and WinPE pieces to restore a PC image.
- An ISO per branch or several editions can be added to the image record without changing the agent flow.

## Left to the builder

- File and class layout inside the existing Join / Software / Agent modules.
- Exact JSON field names and the WinPE script structure, as long as the checks and order above hold.
- Whether extraction uses the DISM PowerShell module or `dism.exe`.
