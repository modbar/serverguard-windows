# Folder Access and Home Folders Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per-folder NTFS access inside shares (with automatic path rules) and AD home folders (`Users$` share, H: drive), managed from the Shares page.

**Architecture:** NTFS work stays in `ServerGuard.Infrastructure/Files` as pure .NET ACL code (testable on a temp dir). AD and SMB calls go through `IPowerShellExecutor` (tested with `FakeExecutor`). Auto-create on new users goes through a small Core interface, so `DirectoryService` stays unchanged.

**Tech Stack:** .NET 10, System.Security.AccessControl, xUnit; React 19 + MUI 7, TanStack Query, i18next.

**Spec:** `docs/superpowers/specs/2026-12-21-folder-access-and-home-folders-design.md`

## Global Constraints
- The `&` in the repo path breaks npx. Run web tools by path from `web/`: `node node_modules/typescript/bin/tsc -b`, `node node_modules/eslint/bin/eslint.js src`, `node node_modules/vite/bin/vite.js build`.
- `dotnet build ServerGuard.slnx` must finish with no warnings, and `dotnet test ServerGuard.slnx` must pass in full.
- No new npm or NuGet packages. The tree is built from MUI `List` and `Collapse`.
- Every string goes in both `en` and `ar` in `web/src/i18n.ts`. Paths are shown `dir="ltr"`.
- SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) never lose access.
- Nothing commits, pushes or releases without the user asking. Touch only this feature's files, because another session shares the folder.

## Review Focus
1. A path rule in the ACL must not count as "real access" in the UI or in Revoke. Test: Grant then Revoke on the parent keeps the child's path rule (Task 1).
2. A folder name with Arabic letters or spaces in the relative path must resolve. Test: `FolderPath_resolves_unicode_and_spaces` (Task 1).
3. A sam whose AD `HomeDirectory` has a trailing `\` or a different case still counts as ours. Test cases in `Home_path_matching` (Task 3).
4. A bulk provision where one user fails still processes the rest. Test: `Bulk_provision_continues_after_failure` (Task 3).
5. A deleted subfolder that is still selected in the tree must show an error message, not crash the dialog. Covered by `FolderPath.Resolve` throwing a validation error (400), which the dialog shows as an `Alert` (Task 5).

---

### Task 1: Per-folder NTFS core

**Files:**
- Create: `src/ServerGuard.Infrastructure/Files/FolderPath.cs`
- Modify: `src/ServerGuard.Infrastructure/Files/NtfsPermissions.cs`, `src/ServerGuard.Infrastructure/Files/FileServerModels.cs`
- Test: `tests/ServerGuard.Core.Tests/FolderAccessTests.cs`

**Interfaces (produces):**
- `static string FolderPath.Resolve(string shareRoot, string? relative)`: the full path of an existing, non-reparse directory under the root. Otherwise it throws `DirectoryValidationException`.
- `static IReadOnlyList<string> FolderPath.Ancestors(string shareRoot, string full)`: the folders from the parent of `full` up to and including `shareRoot`.
- `record FolderNode(string Name, string RelativePath, bool HasChildren, bool InheritanceEnabled, bool HasExplicitRules)` and `record FolderList(IReadOnlyList<FolderNode> Folders, bool Truncated)`.
- `AclEntry` gains a last parameter, `bool PathOnly`.
- `NtfsPermissions`:
  - `PathRights`: `ReadData | ReadAttributes | ReadExtendedAttributes | Traverse | ReadPermissions`.
  - `IsPathRule(FileSystemAccessRule)`: true for exactly `PathRights`, Allow, `InheritanceFlags.None`, not inherited.
  - `FolderList ListFolders(string root, string full)`, capped at 500.
  - `void GrantWithPath(string root, string full, SharePermission grant)`.
  - `void RevokePath(string full, string identity)`.
  - `void SetInheritance(string root, string full, bool enabled)`.
  - `Grant` and `Revoke` now remove only non-path explicit rules, using `RemoveAccessRuleSpecific` on each one.

- [ ] **Step 1: Write the failing tests** in `FolderAccessTests` (a temp tree `root\A\B`, plus `root\Sib`, `IDisposable` cleanup). Use the Users SID `S-1-5-32-545`.
  - `Resolve_rejects_escape`:
    - `".."`, `"A\\..\\.."` and `"C:\\Windows"` throw;
    - a missing `"Nope"` throws;
    - `""` returns the root;
    - a junction `root\J` → `C:\Windows`, made with `Directory.CreateSymbolicLink` and skipped when that throws `IOException` / `UnauthorizedAccessException`, makes `"J"` throw.
  - `FolderPath_resolves_unicode_and_spaces`: `root\مالية 2026` resolves.
  - `GrantWithPath_adds_path_rules_to_ancestors`:
    - granting Read on `A\B` gives `B` an Allow rule with `ContainerInherit|ObjectInherit`;
    - `A` and `root` each get exactly one rule for the SID with `PathOnly == true` and `AppliesTo == "folder"`;
    - `Sib` has no rule for the SID.
  - `Revoke_on_parent_keeps_path_rule`:
    - after `GrantWithPath` on `A\B`, `Grant(A, Modify)` then `Revoke(A, sid)`;
    - `A` still has the path rule and no non-path rule;
    - `RevokePath(A, sid)` removes it.
  - `SetInheritance_copies_then_restores`:
    - `SetInheritance(root, A, false)` → `Read(A).InheritanceEnabled == false`, and the rules inherited before are now explicit;
    - `true` → enabled again;
    - `SetInheritance(root, root, false)` throws.
  - `ListFolders_lists_children`: `A` (HasChildren true) and `Sib`, in order by name.
- [ ] **Step 2:** Run `dotnet test tests/ServerGuard.Core.Tests --filter FolderAccessTests`. Expected: FAIL (it does not compile).
- [ ] **Step 3: Implement** the interfaces above.
  - **`Resolve`:**
    1. Split on `\` and `/` and drop empty segments.
    2. Reject `.`, `..`, `:` and invalid file name characters.
    3. Walk the segments from the root and check each with `DirectoryInfo.Exists` and `!Attributes.HasFlag(ReparsePoint)`.
    4. At the end, check that `Path.GetFullPath` starts with `root + "\\"` or equals the root, compared without regard to case.
  - **`SetInheritance`:**
    - off: `SetAccessRuleProtection(true, true)`;
    - on: `SetAccessRuleProtection(false, false)`;
    - either way, then add SYSTEM and Administrators Full (all) if missing.
- [ ] **Step 4:** Run the same filter. Expected: PASS. The existing `Ntfs_baseline_grant_and_revoke` must still pass.

### Task 2: Per-folder API

**Files:**
- Modify: `src/ServerGuard.Infrastructure/Files/FileServerService.cs`, `src/ServerGuard.Api/Endpoints/FileEndpoints.cs`
- Test: `tests/ServerGuard.Core.Tests/FolderAccessTests.cs`

**Interfaces:**
- Consumes: Task 1.
- Produces, on `FileServerService`:
  - `Task<string> FolderAsync(string share, string? path, CancellationToken ct)`: resolves the share path, refuses system shares (`IsSystem` from `GetSharesAsync`), then returns `FolderPath.Resolve`.
  - `GetFoldersAsync(share, path)` → `FolderList`.
  - `GetPermissionsAsync(share, path?)` → `FolderAcl`.
  - `GrantAsync(share, path?, grant)`: at the root it calls plain `Grant`; otherwise `GrantWithPath`.
  - `RevokeAsync(share, path?, identity)`.
  - `RevokePathAsync(share, path?, identity)`.
  - `SetInheritanceAsync(share, path?, bool enabled)`.
- Endpoints, as in the spec table, plus `POST /files/share/permissions/revoke-path` (audit `files.permission.revoke-path`):
  - `path` is an optional query parameter;
  - the audit target is `share` or `share\path`;
  - existing callers with no `path` keep working.

- [ ] **Step 1: Failing test** `System_shares_are_refused`: a `FakeExecutor` answers `Get-SmbShare` with `{Name:"SYSVOL", Path:<temp>, Special:false}`, and `FolderAsync("SYSVOL", "")` throws `DirectoryValidationException`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement the service methods and endpoints.
- [ ] **Step 4:** Run `dotnet build ServerGuard.slnx` (0 warnings) and the filter. Expected: PASS.

### Task 3: Home folder service

**Files:**
- Create: `src/ServerGuard.Core/Directory/IHomeFolderProvisioner.cs`, `src/ServerGuard.Infrastructure/Files/HomeFolderService.cs`, `src/ServerGuard.Infrastructure/Files/HomeFolderModels.cs`
- Modify: `src/ServerGuard.Infrastructure/Files/NtfsPermissions.cs` (home ACL helpers), `src/ServerGuard.Infrastructure/DependencyInjection.cs`
- Test: `tests/ServerGuard.Core.Tests/HomeFolderTests.cs`

**Interfaces (produces):**
- Core:
  - `interface IHomeFolderProvisioner { Task<string?> ProvisionNewUserAsync(string sam, CancellationToken ct = default); }`
  - It returns null when auto-create is off. Otherwise it returns a one-line result. It never throws, except on cancellation.
- Models:
  - `record HomeFolderSettings(string? Root, string ShareName = "Users$", string DriveLetter = "H", bool AutoCreate = false)`;
  - `enum HomeStatus { None, Ok, MissingFolder, ElsewhereConfigured, NeedsRepair }`;
  - `record HomeFolderUser(string Sam, string? Name, string? HomeDirectory, string? HomeDrive, HomeStatus Status, IReadOnlyList<string> AlsoHasAccess)`;
  - `record HomeFolderResult(string Sam, bool Success, string Message)`;
  - `record SetupResult(string Root, string Share, IReadOnlyList<string> Warnings)`;
  - `record ProvisionRequest(IReadOnlyList<string>? Users, string? Group)`.
- `NtfsPermissions`:
  - `OwnerRights` (S-1-3-4);
  - `void ApplyHomeAcl(string path, SecurityIdentifier user)`;
  - `HomeAclCheck CheckHomeAcl(string path, SecurityIdentifier user)`, where `record HomeAclCheck(bool Ok, IReadOnlyList<string> AlsoHasAccess)`;
  - `void RepairHomeAcl(string path, SecurityIdentifier user)`;
  - `void EnsureHomeRoot(string path, bool created)`.
- `HomeFolderService(IPowerShellExecutor ps, FileServerService files)`, implementing `IHomeFolderProvisioner`:
  - `GetSettings()` and `SaveSettings(HomeFolderSettings)`, stored in `JsonFile.PathOf("files","home-folders.json")`. Validation: `LocalPath`, `ShareName`, and the drive letter must match `^[D-Zd-z]$`, stored upper case;
  - `Task<SetupResult> SetupAsync(ct)`;
  - `Task<IReadOnlyList<HomeFolderUser>> ListAsync(ct)`;
  - `Task<HomeFolderResult> ProvisionAsync(string sam, bool repair, ct)`;
  - `Task RemoveAsync(string sam, ct)`;
  - `static bool IsOurs(string? homeDirectory, string shareName, string sam, IEnumerable<string> hostNames)`;
  - `static IReadOnlyList<string> ServerHostNames()`: the FQDN and `Environment.MachineName`.
  - Server name used in `HomeDirectory`: the first of `ServerHostNames()`.
- DI: register `HomeFolderService` as a singleton, and as `IHomeFolderProvisioner` pointing at the same instance.

- [ ] **Step 1: Failing tests** in `HomeFolderTests`:
  - `Settings_are_validated`:
    - the drive letters `"C"`, `"HH"` and `""` throw;
    - `"h"` is saved as `"H"`;
    - a root of `"D:\\"` throws.
  - `Home_acl_is_private` (temp dir, current user's SID):
    - after `ApplyHomeAcl`, inheritance is off;
    - the user has `Rights == "Modify"` (not FullControl);
    - OWNER RIGHTS has an inherit-only Modify rule;
    - the owner is Administrators. If setting the owner is not allowed when not elevated, skip that one assertion with `Skip.If`-style early return, and note it in the test;
    - `CheckHomeAcl(...).Ok` is true.
  - `Repair_keeps_extra_accounts`: add Users (S-1-5-32-545) Read, then remove the OWNER RIGHTS rule. `CheckHomeAcl` gives Ok false, with `AlsoHasAccess` containing the Users name. After `RepairHomeAcl`: Ok true, and Users still present.
  - `Home_path_matching` (`IsOurs`, hosts `["fs1.corp.example.com", "FS1"]`):
    - `\\FS1\Users$\ali`, `\\fs1.corp.example.com\users$\ALI\` and `\\fs1\Users$\ali` → true;
    - `\\OLD\Users$\ali` and `\\FS1\Users$\omar` → false.
  - `Provision_sets_ad_home` (FakeExecutor):
    - `Get-ADUser` returns `{SamAccountName:"ali", SID:<current user SID>, HomeDirectory:null}`;
    - settings root is a temp dir;
    - after `ProvisionAsync("ali", false)`, a `Set-ADUser` command has `Identity == "ali"`, `HomeDrive == "H:"`, and a `HomeDirectory` that ends in `\Users$\ali`;
    - the folder `root\ali` exists.
  - `Provision_does_not_overwrite_other_server`: `HomeDirectory = \\OLD\Users$\ali` with `repair:false` → Success false, and no `Set-ADUser`.
  - `Bulk_provision_continues_after_failure`: this needs the bulk loop as a method `Task<IReadOnlyList<HomeFolderResult>> ProvisionManyAsync(IReadOnlyList<string> sams, Action<string> log, ct)`. With `["ghost","ali"]`, where `Get-ADUser` for ghost fails, it returns 2 results: the first failed, the second succeeded.
  - `Auto_create_off_returns_null`: `ProvisionNewUserAsync` returns null when `AutoCreate` is false.
  - `JsonFile.DataDirectory` points at a temp dir in these tests, and is restored in Dispose.
- [ ] **Step 2:** Run `--filter HomeFolderTests`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - **Setup:** `Get-SmbShare -Name` for the share.
    - It exists with another path → `DirectoryValidationException` that names both paths.
    - It exists on the same path → `Set-SmbShare -FolderEnumerationMode AccessBased -Force`.
    - It is missing → `New-SmbShare` with the same arguments as `CreateShareAsync`, ABE on.
  - **`EnsureHomeRoot`:**
    - a new root gets protected inheritance, SYSTEM and Administrators Full, and Authenticated Users with `PathRights`;
    - an existing root only gets the missing rules added;
    - any other non-admin identities are returned as warnings.
  - **Group:** `Get-ADGroupMember -Identity group -Recursive`, users only.
- [ ] **Step 4:** Run the filter and a full build. Expected: PASS, with 0 warnings.

### Task 4: Home folder API and auto-create hooks

**Files:**
- Modify: `src/ServerGuard.Api/Endpoints/FileEndpoints.cs`, `src/ServerGuard.Api/Endpoints/DirectoryEndpoints.cs`, `src/ServerGuard.Operations/Lifecycle/LifecycleService.cs`
- Test: `tests/ServerGuard.Core.Tests/OperationsTests.cs`

**Interfaces:**
- Consumes: Task 3.
- Endpoints:

  | Method | Route | Audit action |
  |---|---|---|
  | view GET | `/files/home-folders/settings` | — |
  | manage PUT | `/files/home-folders/settings` | `files.home.settings` |
  | manage POST | `/files/home-folders/setup` | `files.home.setup` |
  | view GET | `/files/home-folders` | — |
  | manage POST | `/files/home-folders/provision` `ProvisionRequest` | `files.home.provision.bulk` (`OperationTracker.Start`, one log line per user, success = all ok) |
  | manage POST | `/files/home-folders/user?sam=&repair=` | `files.home.provision` |
  | manage POST | `/files/home-folders/remove?sam=` | `files.home.remove`, detail "folder kept" |

- `POST /directory/users` and `/directory/users/import`: after each successful create, call `IHomeFolderProvisioner.ProvisionNewUserAsync(sam)`.
  - A non-null result is audited as `files.home.provision` (success from the result).
  - In the response it goes in an extra field `homeFolder`. The create response becomes `{ ...UserCreated, homeFolder }`.
  - Keep the existing `UserCreated` fields as they are.
- `LifecycleService` gets an optional last constructor parameter, `IHomeFolderProvisioner? homes = null`. After the account step: if the result is non-null, add `record.Steps.Add(new("home-folder", ok, msg))`.

- [ ] **Step 1: Failing test** `Onboard_failed_home_folder_does_not_fail_onboarding`. Use the existing onboarding test setup, with a stub provisioner that returns `"failed: access denied"`. The onboarding still returns a result, and the record has a `home-folder` step. The stub decides ok from `msg.StartsWith("ok")`, so make the provisioner's messages start with `ok:` or `failed:`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Full `dotnet build` with 0 warnings, and `dotnet test ServerGuard.slnx`. Expected: all pass.

### Task 5: Web: folder tree in the Permissions dialog

**Files:**
- Create: `web/src/pages/shares/FolderTree.tsx`
- Modify: `web/src/pages/Shares.tsx`, `web/src/i18n.ts`

**Interfaces:**
- Consumes: the Task 2 endpoints.
- `FolderTree({ share, selected, onSelect })`:
  - lazy: each node fetches `/api/files/share/folders?name=&path=` when it is expanded;
  - query key `['share-folders', share, path]`;
  - the root node is the share name;
  - a "more not shown" line appears when the list is truncated.

- [ ] **Step 1:** Make `PermissionsDialog` `maxWidth="lg"`:
  - The tree sits on the start side (`md` 4 columns); the stack is vertical on `xs`.
  - The other side has:
    - a breadcrumb (`dir="ltr"`);
    - the inheritance `Switch` (hidden at the root), with label `shares.inheritFromParent`;
    - the ABE warning and a "Turn on hiding" button when `!share.accessBased`;
    - the existing table, which uses `?path=` on all calls.
  - Chips:
    - `shares.pathOnly` on `pathOnly` rows, whose remove button calls `revoke-path`;
    - `shares.inherited` on inherited rows, which have no remove button.
  - A caption `shares.pathNote` under the grant form.
  - Mutation errors show in an `Alert`.
- [ ] **Step 2:** Add the keys in both `en` and `ar`: `inheritFromParent`, `pathOnly`, `inherited`, `pathNote`, `abeOffWarning`, `turnOnAbe`, `folders`, `moreFolders`, `inheritanceChanged`.
- [ ] **Step 3:** From `web/`, run tsc, eslint and the vite build. Expected: all clean.

### Task 6: Web: "User folders" tab

**Files:**
- Create: `web/src/pages/shares/HomeFolders.tsx`
- Modify: `web/src/pages/Shares.tsx` (4th tab), `web/src/i18n.ts`

- [ ] **Step 1:** Build `HomeFolders({ manage })`:
  - A settings card: Root (ltr), share name, drive letter `Select` D–Z, an AutoCreate `Switch`, Save, and a "Set up" button. Setup warnings show in an `Alert severity="warning"`.
  - A users table: sam, name, home directory (ltr), drive, and a status `Chip` with colours:
    - Ok success;
    - None default;
    - MissingFolder, NeedsRepair and ElsewhereConfigured warning.
  - "Also has access" appears as caption text.
  - Row actions: Create (when None or MissingFolder), Repair (when NeedsRepair or ElsewhereConfigured), and Remove. Remove uses `ConfirmDialog` with text `homes.removeConfirm`, which says the files are kept.
  - "Create for…": a dialog with a radio for users or group, the `IdentityInput` reused from Shares, and a list of users. It POSTs provision and shows the operation log, the same way the FSRM install does in this file.
- [ ] **Step 2:** Add an `en` and `ar` `homes.*` key for every label above, and add `shares.tabHomes`.
- [ ] **Step 3:** Run tsc, eslint and the vite build. Expected: clean.

### Task 7: Verify in the preview

- [ ] **Step 1:** Back up `artifacts/dev-data`, for example by copying it to the scratchpad.
- [ ] **Step 2:** Run `preview_start {name: "serverguard-http"}` (port 5180) and open `/shares`.
  - Check the Permissions dialog tree and the User folders tab in AR (RTL) and EN (LTR), dark and light.
  - Read the console for errors.
  - Take screenshots.
- [ ] **Step 3:** Stop the preview and restore `artifacts/dev-data`.
- [ ] **Step 4:** Run the final full `dotnet build ServerGuard.slnx`, `dotnet test ServerGuard.slnx`, and the three web commands. Expected: all clean.
