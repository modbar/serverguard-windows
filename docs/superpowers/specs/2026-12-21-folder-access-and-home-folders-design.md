# File shares: access per folder, and private home folders

## Why
- On a shared folder (for example `Company`), IT wants to decide **who can open each folder inside it**: `Company\Finance` for Finance only, `Company\HR\Salaries` for two named people. A user who has no access must not even see the folder.
- Every employee needs a place for their own files that **no other employee** can open, and it should appear on their PC with no manual setup.

## How it works today (1.16.0)
- Creating a share makes the folder with a locked NTFS baseline: inheritance off, SYSTEM and Administrators full control, CREATOR OWNER full on what users create, then the chosen groups (Read / Modify / Full). At the share level, Authenticated Users get Change and Administrators get Full. The real control is NTFS. Access-Based Enumeration (ABE) is on by default (`FileServerService.CreateShareAsync`, `NtfsPermissions.ApplyShareBaseline`).
- The Permissions dialog reads, grants and revokes **only on the share's root folder** (`/api/files/share/permissions?name=`). Subfolders cannot be browsed or changed.
- Grant replaces an identity's explicit rules with one Allow rule that inherits to everything below. Revoke refuses SYSTEM and Administrators.
- Nothing in the product sets a user's home folder (`homeDirectory` / `homeDrive`).

## Goals
1. **Per-folder access.** In the Permissions dialog, browse the share's subfolders as a tree, pick any folder at any depth, and grant or revoke Read / Modify / Full for a user or a group on that folder.
2. **Make a folder private.** Stop a folder taking permissions from its parent, so only what is set on it applies, and turn this back on.
3. **Reachability.** A user granted access to a deep folder only, such as `Company\HR\Salaries`, can still reach it from the share. They see the folder names along the path, and no files or other folders they have no access to.
4. **Home folders (AD home folder).** One hidden share `Users$` holding one folder per user. Each folder is open to that user only (plus SYSTEM and Administrators). The user's AD account gets `HomeDirectory = \\<server>\Users$\<sam>` and `HomeDrive = H:`, so Windows maps H: at sign-in.
5. Create home folders for selected users or for every member of a group in one action, and, if IT turns it on, automatically for every new user created through ServerGuard.
6. Every change is written to the audit log, as everywhere else in the product.

## Non-goals
- Deny rules. Only Allow rules are offered: Deny overrides group membership in surprising ways.
- Changing who owns files, or permissions on single files.
- Folder redirection of Documents and Desktop (a GPO). Possible later, not now.
- Moving or archiving a home folder when the user is deleted.

## Anti-goals
- Any path in a request reaching outside the share's folder (`..`, absolute paths, junctions or symbolic links that point elsewhere).
- SYSTEM or Administrators losing access to any folder. Backups and management depend on them.
- A home folder that another ordinary user can open, or whose permissions its owner can change to share it out.
- ServerGuard deleting a user's files. Removing a home folder only clears the AD setting, and the folder stays.
- User creation failing because the home folder step failed.

## Approaches

### Per-folder access
- **A. NTFS permissions per folder, with automatic "see the path" rules (chosen).** This is the same model as today, applied to any folder under the share. When access is granted on a deep folder, each parent folder up to the share root gets a small rule for that identity: list this folder only, with no files and no inheritance. ABE hides every sibling folder they cannot open. This is how Microsoft recommends doing it on a file server.
- **B. One share per protected folder.** Simple to understand, but shares multiply, drive mappings multiply, and nesting is impossible.
- **C. Groups only, one AD group per folder (AGDLP).** Clean for big estates, but the user asked for per-user access. Groups are still fully supported inside A.

### Private folders
- **A. AD home folder (chosen by the user).** Windows maps H: by itself at sign-in.
- **B. Folders in a share with no AD change.** Simpler, but every user would have to open or map the path by hand.

## Design

### Backend: per-folder permissions (`ServerGuard.Infrastructure/Files`)
- `FolderPath.Resolve(shareRoot, relative)`: `relative` uses `\` or `/`. Empty means the root. It rejects rooted paths, `..` segments, illegal characters and segments over 255 characters. It combines with `Path.GetFullPath`, then checks the result is still under the root. Each segment from the root down must exist, be a directory, and **not be a reparse point** (junction or symlink). Any failure throws `DirectoryValidationException`.
- `NtfsPermissions.ListFolders(path)`: the direct subfolders, as `FolderNode(Name, RelativePath, HasChildren, InheritanceEnabled, HasExplicitRules)`. Reparse points and hidden or system folders are skipped. The list is capped at 500, with a `Truncated` flag.
- `Grant(path, grant)` and `Revoke(path, identity)` keep their behaviour and now take any resolved folder.
- `GrantWithPath(shareRoot, folder, grant)`: grants on `folder`. Then, for each ancestor strictly between `folder` and the share root, and on the share root itself, it adds a **path rule** for the same SID if that SID has no allow rule there already: `ReadData | ReadAttributes | ReadExtendedAttributes | Traverse | ReadPermissions` (ListDirectory plus traverse), `InheritanceFlags.None`, `PropagationFlags.None`, Allow. Because the rule does not inherit, it never gives access to files or other subfolders.
- **Path rules are kept apart from real access.** *(Calls made at design time.)*
  - `Grant` and `Revoke` purge only that SID's **non-path** explicit rules. They remove the existing rules one by one with `RemoveAccessRuleSpecific`, not with `PurgeAccessRules`. So a grant or revoke on `Company\HR` never breaks the path to `Company\HR\Salaries`.
  - Path rules are removed only by an explicit "Remove path rule" action on the "path only" row (`POST /files/share/permissions/revoke-path`, audit `files.permission.revoke-path`). Nothing removes them automatically: cleaning them up safely would mean scanning the whole subtree. They only show folder names, and ABE hides folders the user cannot open.
- **Which shares get it** *(call)*:
  - Only shares that are not system shares (`IsSystem` false: not `C$`, `ADMIN$`, `NETLOGON`, `SYSVOL` or `print$`).
  - A share on a drive root is still blocked by `LocalPath`. The server rejects anything else with a validation error.
  - If ABE is off on the share, the dialog shows a warning that users will see folder names they cannot open, with a "Turn on hiding" button that calls the existing `PUT /files/share`. It is never turned on silently.
- `SetInheritance(path, enabled)`:
  - **off**: `SetAccessRuleProtection(true, preserveInheritance: true)`. The inherited rules are copied as explicit rules, so nobody loses access in the moment, and IT then removes who should not be there.
  - **on**: `SetAccessRuleProtection(false, …)`. Explicit rules are kept.
  - SYSTEM and Administrators are re-added if they are missing.
  - The share root is refused: it is always protected by the baseline.
- `Read` gains a `PathOnly` flag on `AclEntry`, true for the path-rule shape above, so the UI can label it.

### API (`FileEndpoints`)
| Method | Route | Policy | Audit action |
|---|---|---|---|
| GET | `/files/share/folders?name=&path=` | view | — |
| GET | `/files/share/permissions?name=&path=` | view | — |
| POST | `/files/share/permissions?name=&path=` `{identity, level}` | manage | `files.permission.grant` (target `share\path`) |
| POST | `/files/share/permissions/revoke?name=&path=` `{identity}` | manage | `files.permission.revoke` |
| POST | `/files/share/inheritance?name=&path=` `{enabled}` | manage | `files.inheritance.set` |

- `path` is optional everywhere, and empty means the share root, so the existing calls keep working.

### Backend: home folders (`ServerGuard.Infrastructure/Files/HomeFolderService.cs`)
- **Settings**, in `JsonFile.PathOf("files", "home-folders.json")`: `HomeFolderSettings(string? Root, string ShareName = "Users$", string DriveLetter = "H", bool AutoCreate = false)`.
  - Validation: `Root` goes through `FileServerService.LocalPath`.
  - The share name goes through `ShareName`.
  - The drive letter must be a single letter from D to Z.
- **Setup** (`POST /files/home-folders/setup`), idempotent *(calls on existing state)*:
  - **New root:** created, then given this ACL:
    - inheritance off;
    - SYSTEM and Administrators Full;
    - Authenticated Users the path rule, this folder only, so users can reach their own folder. ABE hides the other users' folders.
  - **Existing root:** nothing is removed. SYSTEM and Administrators Full and the Authenticated Users path rule are **added** if missing. Inheritance is not changed, so child folders keep what they inherit. The result lists any other accounts with access as a warning.
  - **Share:** if `Users$` does not exist, it is created: ABE on, Administrators Full, Authenticated Users Change. If it exists on the same path, it is left as it is and ABE is turned on. If it exists **on another path**, Setup refuses, and the error names both paths.
- **Provision one user** `ProvisionAsync(sam)`:
  1. The user is resolved with `Get-ADUser`, which also gives the SID.
  2. The folder is `Root\<sam>`. If it does not exist, it is created. Its ACL is set:
     - inheritance off;
     - SYSTEM and Administrators Full;
     - **the user Modify** (not Full), on this folder, subfolders and files;
     - **OWNER RIGHTS (S-1-3-4) Modify, inherit-only**;
     - the owner is Administrators.

     *(Call.)* OWNER RIGHTS takes away the implicit "change permissions" right that Windows gives the owner of each file or folder the user creates. Without it, the user could share a single file out to a colleague, who could open it by its full path. This keeps the anti-goal for everything inside the folder, not only the folder itself.
  3. If the folder already exists, its contents are left alone and its ACL is checked *(call)*:
     - **`NeedsRepair`** means a required rule is missing (SYSTEM Full, Administrators Full, the user Modify, OWNER RIGHTS), or inheritance is on.
     - **Extra accounts** with access (a manager, a backup account) do **not** make it `NeedsRepair`. They are listed as "Also has access: …" so IT can see them.
     - **"Repair"** only adds the missing rules and turns inheritance off (keeping the rules as explicit). It never removes access that IT added.
  4. `Set-ADUser -Identity sam -HomeDirectory \\<server FQDN>\Users$\<sam> -HomeDrive H:`.
  5. The result is `HomeFolderResult(Sam, Status, Message)`.
- **Bulk** (`POST /files/home-folders/provision` `{users?: string[], group?: string}`) runs as an `OperationTracker` operation, with one log line per user. One user failing does not stop the others.
- **List** (`GET /files/home-folders`): `Get-ADUser -Filter * -Properties HomeDirectory,HomeDrive`. Each user gets a status:
  - `None`;
  - `Ok`;
  - `MissingFolder`;
  - `ElsewhereConfigured`: the home folder points at another server or share. ServerGuard does not overwrite it without "Repair". *(Call.)* A `HomeDirectory` counts as ours when it is `\\<host>\<ShareName>\<sam>`, compared without regard to case, and `<host>` is this server's short name or its FQDN.
  - `NeedsRepair`.
- **Remove** (`POST /files/home-folders/remove?sam=`) clears `HomeDirectory` and `HomeDrive`. **The folder and files are kept.** The audit detail says so.
- **Auto-create:** when `AutoCreate` is on, the create-user endpoint, CSV import and Lifecycle joiner call `ProvisionAsync` after the user exists. A failure is logged and audited as `files.home.provision` failed. It does not fail or roll back the user creation. The setting is read through an `IHomeFolderProvisioner` interface in Core, so `DirectoryService` stays unchanged.
- **Server name:** the FQDN of the machine ServerGuard runs on (`Dns.GetHostEntry("").HostName`), with a fallback to `Environment.MachineName`.

### Web (`web/src/pages/Shares.tsx`, `web/src/i18n.ts` in Arabic and English)
- **Permissions dialog**, made wider:
  - On the start side, a folder tree that loads lazily when a folder is expanded.
  - On the other side, the existing permissions table for the selected folder. It adds:
    - a breadcrumb of the folder path, which stays LTR;
    - a "Takes permissions from the parent folder" switch, hidden on the share root;
    - a "path only" chip on path rules;
    - a "Inherited" chip on inherited rules, which have no remove button. They are removed on the parent or by turning inheritance off.
  - A note under the grant form says that a user granted here can see the names of the folders above it.
- **New tab "User folders" / "مجلدات المستخدمين":**
  - A setup card: root folder, share name, drive letter, an "Auto-create for new users" switch, and a "Set up" button.
  - A table of users with home folder path, drive and status.
  - Row actions: Create, Repair, Remove (with a confirm that says the files are kept).
  - A "Create for…" button with a user-or-group picker, which starts the bulk operation and shows its log.
- Everything works in RTL and LTR, dark and light.

### Tests (`tests/ServerGuard.Core.Tests`)
- `FolderPath.Resolve`: `..`, rooted paths, a junction inside the share, a missing folder, and the empty path equal to the root.
- `GrantWithPath` on a temp tree: the target gets the inheriting rule, and the ancestors get exactly the non-inheriting path rule. A file in a sibling folder is not readable by that SID (checked with the ACL rules, not by impersonating).
- `SetInheritance` off then on, on a temp tree: rules are copied, then restored. The root is refused.
- Home folder ACL on a temp dir with the current user: Modify, not Full; OWNER RIGHTS inherit-only; inheritance off; owner Administrators. Repair adds missing rules and keeps an extra account.
- Grant and Revoke on an ancestor keep the path rule. "Remove path rule" removes only the path rule.
- Home path matching: short name, FQDN and case all count as ours, and another server counts as `ElsewhereConfigured`.
- `HomeFolderSettings` validation, the `Set-ADUser` and `New-SmbShare` command shapes (as the existing `ScreenCommands` test does), and status classification from fake AD rows.
- Auto-create: a provisioner failure does not fail `CreateUser`.

## Left to the builder
- The exact tree component (MUI `SimpleTreeView` from `@mui/x-tree-view` is **not** installed and needs no download, so the tree is built with `List` and `Collapse`).
- The release number is decided at release time. 1.17.0 and 1.18.0 are already reserved for other features.
