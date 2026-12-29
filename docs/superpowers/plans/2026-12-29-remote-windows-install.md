# Remote Windows Install Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** From the device page, put a fresh Windows from a server-kept Microsoft ISO on C: of a branch PC that still boots. The PC then comes back joined, exactly as after Part 1.

**Architecture:**
- **Server:** extracts one edition, WinPE and `boot.sdi` from an uploaded ISO. It runs Part 1's `ResetJob` in a new `image` mode and offers the image files through the distribution point (`kind = image`).
- **Agent:** shrinks C: into a temporary `SGIMAGE` partition, downloads the files into it and stages drivers, a per-job WinPE script and Part 1's kit. It then boots WinPE once through a ramdisk BCD entry.
- **WinPE:** checks the target, formats it, applies the image, makes it bootable, adds the kit and removes the partition.

**Tech Stack:** .NET 10 minimal APIs, xUnit, JsonFile storage, DISM PowerShell module (server), Storage cmdlets / `bcdedit` / `pnputil` / `diskpart` (agent, WinPE), React + MUI, i18n (ar/en).

**Spec:** `docs/superpowers/specs/2026-12-29-remote-windows-install-design.md`. It builds on `2026-12-29-reset-and-join-design.md` and `2026-12-29-branch-distribution-point-design.md`.

## Global Constraints

- **Agent version:** the image install needs agent **1.27.0**: `AgentFeatures.MinImageInstall = "1.27.0"`, with command `image-and-join`.
- **Version and branch:**
  - `Directory.Build.props` stays at 1.24.0; it is bumped at release.
  - Work on branch `remote-windows-install`, which is built on `branch-distribution-point`.
  - No push, no merge, no release.
- **Who and where:** SuperAdmin only; servers and DCs refused; x64 only. Home edition is allowed.
- **Defaults:**
  - temporary partition = image files + drivers + 1 GB, label `SGIMAGE`, NTFS;
  - C: keeps ≥ 10 GB free after the shrink;
  - `Suspend-BitLocker -RebootCount 2`;
  - one-time boot through `bcdedit /bootsequence`;
  - 30 s before the restart;
  - the DP wait limit is the DP's `MaxWait` (36 h);
  - an open job fails after 7 days;
  - the "didn't come back" alert fires 3 h after `installing`.
- **Job states, in order:** `requested, checking, copying-files, preparing-disk, downloading-image, staging-kit, installing, resetting, agent-back, joining, completed`. Image jobs never use `resetting`; reset jobs never use `preparing-disk`, `downloading-image` or `installing`.
- **Licence:** one MAK / volume key for all PCs, sealed with SecretBox, never returned to the web. Retail keys are not supported.
- **Audit:** `windows.image.upload`, `windows.image.edition`, `windows.image.key` (no key in the text), `windows.image.delete`, `device.image-and-join`.
- **Build and tools:**
  - No new NuGet packages.
  - Build with 0 warnings (warnings are errors).
  - Keep real company data out (contoso, 10.147.17.x).
  - Run web node tools by path from `web/`.
- **Testing:** lab tests run on VMs only. Never run the disk, BCD or BitLocker code on the developer's PC; it sits behind seams and is unit-tested through them.

## Plan rulings against the spec

- **Admin account by SID (spec: "by SID").** Unattend's `LocalAccount/Group` takes a group *name*, so the SID cannot go there. The unattend drops `<Group>`, and `SetupComplete.cmd` runs `net localgroup` with the name resolved from `S-1-5-32-544` inside the new Windows (PowerShell, before `first-boot.ps1`). Part 1 gains this too.
- **Language.** For image jobs, unattend `UILanguage` is the **image's** language; Part 1 keeps the PC's. Input, system and user locales come from the PC in both modes.
- **WinPE script.**
  - The generic `startnet.cmd` baked into `boot.wim` only finds the `SGIMAGE` partition (marker `sg-job.txt` with the job id) and runs `sg-install.cmd` from it.
  - The agent writes `sg-install.cmd` per job with the exact disk and partition numbers and the expected `diskpart` "detail partition" lines.
  - This keeps the format guard testable as generated text, and the ISO's WinPE has no PowerShell.
- **State order.** `preparing-disk` (shrink C:, create `SGIMAGE`) comes **before** `downloading-image`; the spec's flow puts the shrink inside step 3, so this only names that sub-step.

## Review Focus

1. **Wrong target.** A partition whose offset, size or (GPT) GUID differs from `job.json` must never be formatted: the script exits to the old Windows. (Task 7: `InstallScript_FormatsOnlyAfterAllChecks`, `InstallScript_Mismatch_RestartsWithoutFormat`.)
2. **Undo.** A failure or cancel at any step before `installing` undoes everything: BCD entry, temporary partition, C: size, BitLocker suspension. (Task 8: `Run_FailsAt_EachStep_UndoesInReverse`, `Run_CancelledBeforeInstall_Undoes`.)
3. **Server gate.** The restart into WinPE happens only after the server confirms the job is still open, as Part 1 does before the wipe. (Task 8: `Run_ServerRefusesInstalling_UndoesNoRestart`.)
4. **Image download source.** It goes to HQ when the DP is stale, failing, lacks the files without planning them, or the job asked for HQ now; it waits only for a working DP that has the files planned, up to 36 h. (Task 4: `ImageSources_*`.)
5. **Unsupported disks.** MBR with 4 primaries; C: as the active system partition; a dynamic disk; a C: that cannot shrink enough: each must refuse with nothing changed. (Task 6: `ImageChecks_*`.)

---

### Task 1: Shared contracts and rules

**Files:**
- Modify: `src/ServerGuard.Core/Join/ResetJoinModels.cs`, `src/ServerGuard.Core/Agents/AgentContracts.cs`, `src/ServerGuard.Core/Distribution/DistributionContracts.cs`
- Create: `src/ServerGuard.Core/Join/WindowsImageModels.cs`
- Test: `tests/ServerGuard.Core.Tests/WindowsImageCoreTests.cs`

**Interfaces:**
- Produces:
  - `ResetJobStates.PreparingDisk = "preparing-disk"`, `DownloadingImage = "downloading-image"`, `Installing = "installing"`, with `Order` as in Global Constraints.
  - `ResetModes.Reset = "reset"` and `ResetModes.Image = "image"`.
  - `AgentCommandTypes.ImageAndJoin = "image-and-join"` (in `All`, refused by `ResetJoinRules.AllowedOnGenericEndpoint`).
  - `AgentFeatures.MinImageInstall = "1.27.0"`, with `MinimumFor(ImageAndJoin)` returning it.
  - `DpContentKinds.Image = "image"`.
  - `WindowsImageFile(string Name, string Sha256, long Size, IReadOnlyList<PackageSource>? Sources = null)`, where Name is one of `boot.wim`, `boot.sdi`, `install.wim`.
  - `WindowsImageKit(IReadOnlyList<WindowsImageFile> Files, string Edition, string Language, string Version, string GenericKey, string? LicenceKey, bool Waiting)`.
  - `ResetKitManifest` gains `string Mode = ResetModes.Reset` and `WindowsImageKit? Image = null`.
  - `ImageStartRequest(Guid BranchId, string ConfirmName, bool NoDataDriveOk, bool UnsupportedHardwareOk, bool FromHqNow)`.
  - `GenericKeys.For(string editionName) → string?`: Microsoft's published generic setup keys:
    - Pro `VK7JG-NPHTM-C97JM-9MPGT-3V66T`
    - Pro N `2B87N-8KFHP-DKV6R-Y2C8J-PKCKT`
    - Enterprise `NPPR9-FWDCX-D2C8J-H872K-2YT43`
    - Education `NW6C2-QMPVW-D7KKK-3GKT6-VCFB2`
    - Pro Education `8PTT6-RNW4C-6V7J2-C2D3X-MHBPB`
    - Home `YTMG3-N6DKC-DKB77-7M9GH-8HVX7`
    - names matched by the edition name ending ("Windows 11 Pro" → Pro); anything else → null.
  - `ImageRules.TempPartitionBytes(IEnumerable<long> fileSizes, long driverBytes) = sum + driverBytes + 1 GB`.

- [ ] **Step 1: Write the failing tests**
  - `States_Order_ImageStepsBeforeResetting`
  - `ImageAndJoin_NeedsAgent127_AndNotGeneric`
  - `GenericKeys_ProEnterpriseEducation_HomeNull_ForUnknown` (asserts "Windows 11 Pro", "Windows 10 Enterprise", "Windows 11 Education" and the null case)
  - `TempPartitionBytes_AddsDriversAndOneGb`
  - `Manifest_DefaultsToResetMode`
- [ ] **Step 2: Run** `dotnet test tests/ServerGuard.Core.Tests --filter WindowsImageCoreTests`. Expected: FAIL (compile errors: types missing).
- [ ] **Step 3: Implement** the contracts above.
- [ ] **Step 4: Run** the filter. Expected: PASS. Then run the whole `dotnet test`. Expected: green (Part 1 tests unchanged).
- [ ] **Step 5: Commit** `"Remote Windows install: shared contracts"`.

### Task 2: The Windows image on the server

**Files:**
- Create: `src/ServerGuard.Infrastructure/Join/WindowsImageService.cs`, `src/ServerGuard.Infrastructure/Join/IImageTools.cs`, `src/ServerGuard.Infrastructure/Join/DismImageTools.cs`, `src/ServerGuard.Infrastructure/Join/startnet.cmd` (embedded resource)
- Test: `tests/ServerGuard.Core.Tests/WindowsImageServiceTests.cs`

**Interfaces:**
- Consumes: `SecretBox`, `JsonFile`, `TimeProvider`.
- Produces:
  - `IImageTools`:
    - `Task<IReadOnlyList<ImageEdition>> EditionsAsync(string iso, CancellationToken ct)`
    - `Task ExtractAsync(string iso, int index, string outDir, string startnet, CancellationToken ct)`, which writes `boot.wim` (index 1 only, `startnet.cmd` injected), `boot.sdi` and `install.wim` (the one edition).
  - `ImageEdition(int Index, string Name, string Version, string Language, string Architecture)`.
  - `WindowsImageService(IImageTools tools, SecretBox secrets, TimeProvider clock, ILogger<WindowsImageService> log)` with:
    - `Task<WindowsImageView> StoreIsoAsync(string fileName, Stream body, string actor, CancellationToken ct)`: saves to `{data}\windows-image\upload.iso` and lists the editions; state `uploaded`.
    - `Task<WindowsImageView> ChooseEditionAsync(int index, string actor, CancellationToken ct)`: runs `ExtractAsync` in the background. State goes `extracting` → `ready` (files with size and SHA-256; ISO deleted) or `failed` (error).
    - `void SetKey(string? key, string actor)`
    - `void Delete(string actor)`
    - `WindowsImageView View()`, with no key text, only `HasKey`.
    - `WindowsImage? Ready()`
    - `string? KeyFor()`
    - `string? FilePath(string sha256)`
    - `IReadOnlyList<DpContentItem> Content()`, the three files as `kind = image`.
  - Refusals (`ArgumentException`, with reason):
    - a non-x64 edition;
    - no editions found;
    - an index not in the list;
    - a key not in the `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` form.
  - `DismImageTools` is the real implementation: `Mount-DiskImage`, `Get-WindowsImage`, `Export-WindowsImage`, `Mount-WindowsImage` / `Dismount-WindowsImage -Save` on a copy of `boot.wim` index 1 (exported to a new file first), copy `startnet.cmd` to `Windows\System32\startnet.cmd`, `Dismount-DiskImage`. It uses the existing PowerShell executor, so nothing is run in tests.
  - `startnet.cmd`: runs `wpeinit`, then for each letter C–Z looks for `\sg-job.txt` and `\sg-install.cmd`, and calls the first it finds. With none, it runs `wpeutil reboot`, and the old Windows starts because of the one-time boot.

- [ ] **Step 1: Write the failing tests** (with a fake `IImageTools`):
  - `Upload_ListsEditions_StateUploaded`
  - `Choose_Extracts_Ready_WithSha_AndIsoDeleted`
  - `Choose_ToolFails_StateFailed_WithError`
  - `Choose_NonX64_Refused`
  - `Key_Sealed_NotInView_AndBadFormatRefused`
  - `Content_ThreeImageItems_WhenReady_EmptyOtherwise`
  - `Delete_RemovesFilesAndRecord`
  - `Startnet_RebootsWhenNoJob`, which checks the embedded text has the letter loop and `wpeutil reboot`.
- [ ] **Step 2: Run** `--filter WindowsImageServiceTests`. Expected: FAIL (compile).
- [ ] **Step 3: Implement** the service, the tools and the resource. Register in DI next to `ResetJoinService`.
- [ ] **Step 4: Run** the filter. Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: Windows image on the server"`.

### Task 3: Image jobs on the server

**Files:**
- Modify: `src/ServerGuard.Infrastructure/Join/ResetJoinService.cs`
- Test: `tests/ServerGuard.Core.Tests/ImageJoinServiceTests.cs`

**Interfaces:**
- Consumes: `WindowsImageService` (Task 2) and the Task 1 contracts.
- Produces:
  - `ResetJob.Mode` (default `reset`) and `ResetJob.FromHqNow`.
  - `ResetJobView` gains `Mode`.
  - `ResetJoinService.StartImageAsync(Guid agentId, ImageStartRequest req, string actor, CancellationToken ct) → ResetJobView`:
    - Same checks as `StartAsync`, except it needs `MinImageInstall` and `images.Ready()` ("Upload a Windows ISO first (Join devices > Reset kit)").
    - Queues `image-and-join` with the argument `jobId|no-data-drive-ok|unsupported-hw-ok|hq-now` (flags only when set).
  - `Kit(...)` sets `Mode` and `Image`, with `GenericKey` from `GenericKeys.For(edition)`, `LicenceKey` from `images.KeyFor()`, and the files; `Sources` and `Waiting` come in Task 4.
  - `Report`: `installing` does what `resetting` does today (stamp `ResettingUtc`, quiet the device); the "didn't come back" check uses `ResettingUtc` for both modes.
  - An image job in `preparing-disk`, `downloading-image` or `staging-kit` can be cancelled.
  - Any open job older than 7 days and not yet at `installing`/`resetting` fails (the existing expiry, extended to the new states).

- [ ] **Step 1: Write the failing tests**:
  - `StartImage_NoImage_Refused`
  - `StartImage_OldAgent_Refused`
  - `StartImage_HomeEdition_Allowed`
  - `StartImage_QueuesCommand_WithFlags`
  - `Kit_ImageMode_HasFilesKeysAndEdition`
  - `Report_Installing_StampsAndQuiets`
  - `Cancel_DuringDownload_Allowed`
  - `NotBack_ThreeHoursAfterInstalling_Alerts`
  - `ResetJob_WithoutMode_ReadsAsReset` (an old `reset-jobs.json`)
- [ ] **Step 2: Run** `--filter ImageJoinServiceTests`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the filter, then all `ResetJoin*` tests. Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: image jobs on the server"`.

### Task 4: The image through the distribution point

**Files:**
- Modify: `src/ServerGuard.Software/Distribution/DistributionPointService.cs`, `src/ServerGuard.Software/SoftwareModule.cs` (DI), `src/ServerGuard.Infrastructure/Join/ResetJoinService.cs` (Kit uses it through a `Func`)
- Test: `tests/ServerGuard.Core.Tests/DistributionPointImageTests.cs`

**Interfaces:**
- Consumes: `WindowsImageService.Content()`, `FilePath(sha)` (Task 2), and the DP's `PlannedAsync` / `WorkingDpFor` / `WaitedTooLong` (existing).
- Produces:
  - **Wanted list:** `WantedAsync` adds the image items **after** the packages when the branch has a DP. The ordering changes from smallest-first overall to packages smallest-first, then the image items, so packages fill the quota first.
  - **HQ file lookup:** `FileOf(sha)` also returns image files.
  - **Sources:** `Task<(IReadOnlyList<WindowsImageFile> Files, bool Waiting)> ImageSourcesAsync(Guid clientId, IReadOnlyList<WindowsImageFile> files, bool fromHqNow, Guid jobId, CancellationToken ct)`:
    - all held by a working DP → DP sources;
    - any file planned (not held) and not `fromHqNow` and not waited past `MaxWait` (key `machine|job`) → `Waiting = true`, no sources;
    - otherwise → no sources (HQ).
  - **Kit:** `ResetJoinService.Kit` takes a `Func<Guid, IReadOnlyList<WindowsImageFile>, bool, Guid, Task<(…)>>` hook, wired in DI, so Infrastructure does not reference Software.

- [ ] **Step 1: Write the failing tests**:
  - `Wanted_ImageAfterPackages`
  - `ImageSources_DpHoldsAll_GivesDp`
  - `ImageSources_Planned_Waits`
  - `ImageSources_HqNow_GivesHq`
  - `ImageSources_DoesNotFit_GivesHq`
  - `ImageSources_DpStale_GivesHq`
  - `ImageSources_WaitedTooLong_GivesHq`
  - `FileOf_FindsImageFile`
- [ ] **Step 2: Run** `--filter DistributionPointImageTests`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the filter and all `DistributionPoint*`. Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: image through the distribution point"`.

### Task 5: Endpoints and audit

**Files:**
- Modify: `src/ServerGuard.Api/Endpoints/ResetJoinEndpoints.cs`
- Test: `tests/ServerGuard.Core.Tests/ImageJoinServiceTests.cs` (service-level additions only)

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces (admin endpoints):
  - `GET /api/join/reset-kit/image` → `WindowsImageView` (ManageDomain).
  - `PUT /api/join/reset-kit/image?fileName=` (raw body, no size limit, SuperAdmin) → view; audit `windows.image.upload`.
  - `POST /api/join/reset-kit/image/edition {index}` (SuperAdmin); audit `windows.image.edition`.
  - `PUT /api/join/reset-kit/image/key {key}` (SuperAdmin); audit `windows.image.key` with the text "set" or "cleared".
  - `DELETE /api/join/reset-kit/image` (SuperAdmin); audit `windows.image.delete`.
  - `POST /api/agents/{id}/image-and-join` (`ImageStartRequest`, SuperAdmin); audit `device.image-and-join`.
- Produces (agent endpoints):
  - The existing `GET /api/agent/reset-kit/{jobId}` returns `Image` with sources (Task 4) for image jobs.
  - `GET /api/agent/reset-kit/{jobId}/image/{sha256}`: agent auth, only for the job's own agent while the job is open; serves the file with `enableRangeProcessing: true`.
- Test: `ImageFile_OnlyForOpenJobOfThatAgent`, which covers the rule behind the agent file endpoint as a service method `ImageFileFor(agentId, jobId, sha) → string?`.

- [ ] **Step 1: Write the failing test** `ImageFile_OnlyForOpenJobOfThatAgent`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `ImageFileFor` and the endpoints.
- [ ] **Step 4: Run** the test, then `dotnet build src/ServerGuard.Api`. Expected: PASS, 0 warnings.
- [ ] **Step 5: Commit** `"Remote Windows install: endpoints and audit"`.

### Task 6: Disk facts and checks (agent, pure)

**Files:**
- Create: `src/ServerGuard.Agent/ImageJoin/ImageChecks.cs`
- Test: `tests/ServerGuard.Core.Tests/ImageJoinAgentTests.cs`

**Interfaces:**
- Produces:
  - `DiskFacts(string PartitionStyle /*GPT|MBR*/, bool Dynamic, int PrimaryCount, bool HasExtended, bool OsIsActiveSystemPartition, string Firmware /*UEFI|BIOS*/, int DiskNumber, int PartitionNumber, long Offset, long Size, string? PartitionGuid, long ShrinkableBytes, long FreeBytes, bool OsEncrypted, bool Tpm20, bool SecureBootCapable, string Architecture, int ProductType, bool DataKeysEscrowed)`.
  - `ImageChecks.Problems(DiskFacts f, long needBytes, bool win11, bool unsupportedHardwareOk) → IReadOnlyList<string>`:
    - refuses: dynamic; MBR with 4 primaries and no extended; OS partition active on MBR/BIOS; shrinkable < need; free after shrink < 10 GB; not x64; ProductType ≠ 1; data keys not escrowed;
    - for Windows 11 without TPM 2.0 or Secure Boot capability: refuses unless `unsupportedHardwareOk`.
  - `ImageChecks.Target(DiskFacts f) → ImageTarget(int Disk, int Partition, long Offset, long Size, string? Guid, string Firmware)`.

- [ ] **Step 1: Write the failing tests**, each with one fact changed from a good GPT laptop:
  - `ImageChecks_GoodGpt_NoProblems`
  - `ImageChecks_Dynamic_Refused`
  - `ImageChecks_Mbr4Primaries_Refused`
  - `ImageChecks_MbrActiveOs_Refused`
  - `ImageChecks_CannotShrink_Refused`
  - `ImageChecks_FreeUnder10Gb_Refused`
  - `ImageChecks_Win11NoTpm_RefusedUnlessConfirmed`
  - `ImageChecks_Encrypted_Allowed`
  - `ImageChecks_Home_Allowed`
- [ ] **Step 2: Run** `--filter ImageJoinAgentTests`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: disk checks"`.

### Task 7: Generated boot entry, WinPE script and job file (agent, pure)

**Files:**
- Create: `src/ServerGuard.Agent/ImageJoin/ImageScripts.cs`
- Modify: `src/ServerGuard.Agent/ResetJoin/ResetKitFiles.cs` (admin by SID, UI language parameter, licence key in `FirstBootConfig`), `src/ServerGuard.Agent/ResetJoin/first-boot.ps1` (licence step)
- Test: `tests/ServerGuard.Core.Tests/ImageJoinAgentTests.cs`

**Interfaces:**
- Consumes: `ImageTarget` (Task 6), `ResetKitManifest.Image` (Task 1).
- Produces:
  - **Boot entry:** `ImageScripts.BcdCommands(string tempVolume /*e.g. "\\?\Volume{…}" or letter*/, string firmware) → IReadOnlyList<string[]>`, the `bcdedit` argument arrays:
    - create `{ramdiskoptions}`;
    - set `ramdisksdidevice` / `ramdisksdipath \boot\boot.sdi`;
    - create an osloader entry `/d "ServerGuard install"`;
    - set `device` / `osdevice ramdisk=[X:]\sources\boot.wim,{ramdiskoptions}`, `path \windows\system32\boot\winload.efi` (UEFI) or `winload.exe` (BIOS), `systemroot \windows`, `winpe yes`, `detecthal yes`;
    - `/bootsequence {id}`.

    The created id is parsed from bcdedit's output by `ImageScripts.ParseCreatedId(string output)`.
  - **Removing it:** `ImageScripts.BcdRemove(string id) → string[][]`, which deletes the entry and `{ramdiskoptions}`.
  - **WinPE script:** `ImageScripts.InstallCmd(ImageTarget t, Guid jobId, string uiLanguage) → string` (`sg-install.cmd`). Its order:
    1. log to `%SG%\sg-install.log`;
    2. `drvload` every storage-class `.inf` under `%SG%\drivers`;
    3. a `diskpart` script: `select disk {Disk}` / `select partition {Partition}` / `detail partition`, output to a file;
    4. `findstr /c:"Offset in Bytes: {Offset}"` and, for GPT, `/c:"{Guid}"` on that output; any miss → log, `wpeutil reboot` (no format);
    5. `format` through `diskpart` (`select … / format fs=ntfs quick label=Windows / assign letter=W`);
    6. `dism /apply-image /imagefile:%SG%\install.wim /index:1 /applydir:W:\`;
    7. `bcdboot W:\Windows /f UEFI|BIOS`;
    8. `dism /image:W:\ /add-driver /driver:%SG%\drivers /recurse`;
    9. `xcopy` the kit to `W:\Recovery\OEM\ServerGuard`, then `set TARGETOS=W:\Windows`, `set TARGETOSDRIVE=W:`, `call W:\Recovery\OEM\ServerGuard\after-image.cmd`;
    10. a `diskpart` script that deletes the `SGIMAGE` partition and extends partition {Partition};
    11. `wpeutil reboot`.

    On an error after step 5: log, leave `SGIMAGE`, set the WinPE entry as `bcdedit /default`, `wpeutil reboot` (one retry: a flag file `%SG%\tried.txt` stops a second loop).
  - **Job file:** `ImageScripts.JobJson(Guid jobId, ImageTarget t, int editionIndex, string genericKey) → string` and `ImageScripts.MarkerText(Guid jobId)`.
  - **Unattend:** `ResetKitFiles.UnattendXml(...)` loses the `administratorsGroup` parameter and the `<Group>` element. It gains `productKey` (optional; written as `UserData/ProductKey/Key` in the specialize pass for image jobs). `SetupCompleteCmd()` first adds `SGSetup` to the group resolved from `S-1-5-32-544`.
  - **Licence:** `FirstBootConfig` gains `string? LicenceKey`. `first-boot.ps1` runs `slmgr.vbs /ipk` then `/ato` after the domain join when it is set, and logs only "licence applied" or the error, never the key.

- [ ] **Step 1: Write the failing tests**:
  - `Bcd_Uefi_UsesWinloadEfi_AndBootSequence`
  - `Bcd_Bios_UsesWinloadExe`
  - `ParseCreatedId_ReadsGuid`
  - `InstallScript_FormatsOnlyAfterAllChecks`: the text index of `format` is greater than the indexes of the offset and GUID `findstr` checks.
  - `InstallScript_Mismatch_RestartsWithoutFormat`: the failure branch of the checks reaches `wpeutil reboot` with no `format` before it.
  - `InstallScript_Mbr_NoGuidCheck`
  - `InstallScript_RetryOnlyOnce`
  - `Unattend_NoGroupElement_AndProductKeyWhenGiven`
  - `SetupComplete_AddsSetupAccountBySid`
  - `FirstBoot_LicenceKey_Passed`
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Part 1's callers pass no product key, and Part 1's tests that assert `<Group>` are updated to the new rule (ledger the change).
- [ ] **Step 4: Run** the filter and all `ResetJoin*`. Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: boot entry, WinPE script, kit changes"`.

### Task 8: The image-and-join run (agent flow behind a seam)

**Files:**
- Create: `src/ServerGuard.Agent/ImageJoin/ImageJoinRunner.cs`
- Modify: `src/ServerGuard.Agent/AgentWorker.cs` (route `image-and-join`)
- Test: `tests/ServerGuard.Core.Tests/ImageJoinAgentTests.cs`

**Interfaces:**
- Consumes: `IResetSystem` copy and kit pieces (Part 1), Tasks 6–7.
- Produces:
  - `IImageSystem`:
    - `Task<(IReadOnlyList<string> Problems, IReadOnlyList<CopyItem> Copy, DiskFacts Facts, string Summary)> InspectAsync(ImageFlags f, long needBytes, bool win11, CancellationToken ct)`
    - `Task<(bool Ok, string Summary)> CopyAsync(...)`
    - `Task<string> PrepareDiskAsync(DiskFacts f, long bytes, CancellationToken ct)` → the temporary volume path
    - `Task DownloadAsync(WindowsImageFile file, string target, CancellationToken ct)`: resumable, checks the SHA-256, follows the DP busy back-off
    - `Task StageAsync(ResetKitManifest m, ImageTarget t, string volume, CancellationToken ct)`: drivers, `job.json`, marker, `sg-install.cmd`, kit
    - `Task<string> ArmBootAsync(string volume, DiskFacts f, CancellationToken ct)`: suspends BitLocker when encrypted, creates the BCD entries, returns the id
    - `Task RestartAsync(CancellationToken ct)`
    - the undo methods `DisarmBootAsync(string id)`, `ResumeBitLockerAsync()`, `RemovePartitionAndGrowAsync(string volume)`
  - `ImageFlags(bool NoDataDriveOk, bool UnsupportedHardwareOk, bool FromHqNow)`.
  - `ImageJoinRunner.RunAsync(string? argument, Func<ResetStepReport, Task> report, Func<Guid, Task<ResetKitManifest>> kit, IImageSystem sys, TimeSpan beforeRestart, CancellationToken ct) → (bool Ok, string Output)`:
    - **Steps and reports:** checking → copying-files → preparing-disk → downloading-image → staging-kit → installing.
    - **Waiting:** while the manifest's `Image.Waiting` is true, the runner re-asks the kit every 30 min and stays in `downloading-image` with the detail "waiting for the distribution point".
    - **Server gate:** `installing` is reported *without* `Safe`, like Part 1's `resetting`; a refusal undoes everything.
    - **Undo:** a `finally` undoes in reverse whatever was done unless the restart was issued: BCD, BitLocker, partition. It also runs on cancellation (`OperationCanceledException`).
  - `AgentWorker` routes `ImageAndJoin` like `ResetAndJoin`, through `RunImageJoinAsync`.

- [ ] **Step 1: Write the failing tests** (fake `IImageSystem` that records calls and can fail at a named step):
  - `Run_HappyPath_OrderAndRestart`
  - `Run_ChecksFail_NothingChanged`
  - `Run_FailsAt_EachStep_UndoesInReverse` (a theory over prepare/download/stage/arm)
  - `Run_ServerRefusesInstalling_UndoesNoRestart`
  - `Run_CancelledBeforeInstall_Undoes`
  - `Run_Waiting_AsksAgain_ThenDownloads`
  - `Run_EncryptedOs_ResumeOnUndo`
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the runner and the worker route.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `"Remote Windows install: agent run with undo"`.

### Task 9: The Windows implementation of IImageSystem

**Files:**
- Create: `src/ServerGuard.Agent/ImageJoin/WindowsImageSystem.cs`
- Modify: `src/ServerGuard.Agent/ServerClient.cs` (`DownloadImageFileAsync(agentId, secret, jobId, sha, target, offset, ct)` with Range append, requiring 206 on resume, like `DownloadDpContentAsync`)
- Test: `tests/ServerGuard.Core.Tests/ImageJoinAgentTests.cs` (parsers only)

**Interfaces:**
- Consumes: Tasks 6–8, `SourceDownloader` (DP), Part 1's `WindowsResetSystem` copy/kit helpers (reused, not duplicated: extract what both need into an internal static helper if needed).
- Produces:
  - **Inspect:** one PowerShell script that returns JSON facts:
    - `Get-Partition -DriveLetter C`, `Get-Disk`, `Get-PartitionSupportedSize`;
    - `$env:firmware_type` (or `bcdedit /enum {current}` path `.efi`);
    - `Get-BitLockerVolume C:`, `Get-Tpm`, `Confirm-SecureBootUEFI` (a capability check: an error means not capable);
    - the architecture and `ProductType`.

    `ImageFacts.Parse(json) → DiskFacts` is unit-tested.
  - **Prepare:** `Resize-Partition` (C: size − bytes); `New-Partition -UseMaximumSize` then `Format-Volume -FileSystem NTFS -NewFileSystemLabel SGIMAGE`; a temporary letter (a free one, removed after staging).
  - **Download:** resumable into `{volume}\sources\boot.wim`, `{volume}\boot\boot.sdi` and `{volume}\install.wim`.
  - **Stage:**
    - drivers with `pnputil /export-driver * {volume}\drivers`;
    - `job.json`, `sg-job.txt` and `sg-install.cmd`;
    - Part 1's kit files into `{volume}\kit`, built by the same code as Part 1's `StageKitAsync`, with the image's language and the generic key;
    - no `ResetConfig.xml`.
  - **Arm:** `Suspend-BitLocker -MountPoint C: -RebootCount 2` when encrypted, then the `BcdCommands`.
  - **Restart:** `shutdown /r /t 0 /c "ServerGuard: installing Windows"`.
  - **Undo:** `BcdRemove`, `Resume-BitLocker`, `Remove-Partition` then `Resize-Partition` C: to its supported maximum.

- [ ] **Step 1: Write the failing tests**:
  - `ImageFacts_Parse_GptUefi`
  - `ImageFacts_Parse_MbrBiosActive`
  - `ImageFacts_Parse_MissingTpm_IsFalse`
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Keep every command behind `Probes.RunAsync` / the PowerShell helper, so nothing runs in tests.
- [ ] **Step 4: Run** the filter, then `dotnet build src/ServerGuard.Agent`. Expected: PASS, 0 warnings.
- [ ] **Step 5: Commit** `"Remote Windows install: Windows implementation"`.

### Task 10: Web

**Files:**
- Create: `web/src/pages/resetJoin/WindowsImage.tsx` (image card), `web/src/pages/resetJoin/ImageJoinDialog.tsx`
- Modify: `web/src/api.ts`, `web/src/i18n.ts` (`image.*` en + ar, new states under `resetJoin.state`), `web/src/pages/resetJoin/ResetJoin.tsx` (button next to Reset and join, mode in the status card, a pointer from the Reset refusal for Home / Windows RE), and the Reset kit tab in `web/src/pages/JoinDevices.tsx`

**Interfaces:**
- Consumes: the Task 5 endpoints and `ResetJobView.Mode`.
- Produces:
  - **Image card:**
    - Upload: a file input, sent as a raw `PUT` with `XMLHttpRequest` for progress.
    - Edition: a picker shown after upload; it shows the extraction state and polls every 5 s while `extracting`.
    - Details: version, language and size.
    - Licence key: a field with "key set" / "no key: Windows stays unactivated"; it can be set or cleared.
    - Delete, with confirmation.
  - **Dialog**, shown to SuperAdmin with agent ≥1.27.0 and an image ready:
    - branch;
    - the confirm name;
    - what will happen, including the image's language;
    - the no-D: checkbox;
    - the Windows 11 hardware warning checkbox, shown when the last inventory lacks TPM 2.0 / Secure Boot (or is unknown);
    - "Download from HQ now" when the branch has a DP.
- [ ] **Step 1: Implement** the card, the dialog and the strings.
- [ ] **Step 2: Run** from `web/`:
  - `node node_modules/typescript/bin/tsc -b`
  - `node node_modules/eslint/bin/eslint.js .`
  - `node node_modules/vite/bin/vite.js build`

  Expected: 0 errors.
- [ ] **Step 3: Preview** in Arabic RTL and English LTR, on a **copy** of dev-data on its own port. Leave `artifacts/dev-data` untouched.
- [ ] **Step 4: Commit** `"Remote Windows install: web"`.

### Task 11: Docs and full check

**Files:**
- Modify: `deploy/INSTALL.md`: a new section "تسطيب ويندوز جديد وانضمام (الإصدار الجاي، agent 1.27.0)", before the distribution point section.

- [ ] **Step 1: Write** the section:
  - what it is for (Home, or a broken Windows);
  - uploading the ISO, choosing the edition and the licence key;
  - what happens, step by step;
  - what is refused;
  - what to do if the PC does not come back (the logs: `W:\Windows\Temp\ServerGuard-image.log`, and `sg-install.log` on `SGIMAGE`);
  - the lab checklist from the spec's "Risks and checks": UEFI + Secure Boot VM, BIOS VM, a forced WinPE failure before the format, GPT/MBR partition steps, Home → Pro, English ISO on an Arabic VM, BitLocker on C:, one real laptop.
- [ ] **Step 2: Run** `dotnet build -c Release` and `dotnet test`. Expected: 0 warnings, all green.
- [ ] **Step 3: Commit** `"Remote Windows install: install notes"`.
