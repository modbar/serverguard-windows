# Branch printers from the server: design

**Why:** Today every branch PC gets its printer installed by hand, one PC at a time. The admin wants to set up each printer once, on the server, grouped by branch, and have the right PCs and users get it on their own. Branches that still install printers by hand must keep working.

**What exists:** Network > Printers (`PrinterService`, `/api/printers`) lists the printers already shared on one print server, assigns them to everyone, an AD group or an OU, and writes one GPO "ServerGuard Printers" (Group Policy Preferences, user part, linked to the domain). It cannot create a printer, driver or port, has no idea of branches, and cannot target computers or single users. Branches (`JoinService`, `BranchView`) each have a name, a computer-name prefix, a computer OU (`OuDn`) and subnets.

## Goals
1. Create a network printer on the print server from ServerGuard: name, IP, driver, branch. ServerGuard makes the port, installs the driver if needed, adds and shares the printer, and turns on **Branch Office Direct Printing**, so PCs print straight to the printer's IP on their own LAN and pages never cross ZeroTier/VPN.
2. Show printers grouped by branch, with a "General" group for printers not tied to a branch.
3. Assign a printer to: a whole branch, one computer, a computer group, one user, a user group, a user OU, or everyone. Any printer can be the default for an assignment.
4. Keep manual printers working: never remove printers installed by hand on a PC, and let the admin register an existing share from any machine (for example `\\BRANCH-PC\HP`) under a branch and assign it the same way.
5. Delivery stays Group Policy (chosen by the admin): PCs get printers at sign-in or on the next policy refresh.

## Non-goals
- Agent-based install and per-device install status (possible later: the agent reports installed printers).
- USB printers attached to a PC (they can be registered as a manual share, goal 4).
- Branch admins managing their own branch printers (only `ManageDomain`, as today).
- Print queues, job history, page counting, toner (toner stays in Network devices / SNMP).
- One print server per branch. One print server, as today; manual shares can live anywhere.

## Anti-goals
- Pages from a branch going to the head-office server and back.
- ServerGuard deleting a printer a user or a branch admin installed by hand.
- A printer silently changing for users who were not targeted.

## Approaches (delivery)
1. **Group Policy Preferences, extended (chosen).** Same GPO, more targeting kinds. Works for every domain PC with or without the agent, user targeting works, no agent update. No per-PC result; arrival at sign-in or within ~90 minutes (admin can push `gpupdate` from ServerGuard).
2. Through the agent. Fast and reports per PC, but needs a new agent everywhere, runs as SYSTEM (user targeting hard) and skips PCs without an agent. Rejected for now.

## Design

### Creating a printer on the server
- Form: branch (or General), printer name, IP or host name, driver, share name (default = name), location (default = branch name), comment.
- Driver: pick from the drivers installed on the print server (`Get-PrinterDriver`), or install a new one from an INF path on the server (`Add-PrinterDriver -Name -InfPath`). Downloading drivers is the admin's job.
- Port: `Add-PrinterPort -Name SG_<branchPrefix>_<ip> -PrinterHostAddress <ip>` (no SNMP). The branch prefix in the name lets two branches use the same LAN IP. Reuse the port if it exists with the same address.
- Printer: `Add-Printer -Name -DriverName -PortName -Shared -ShareName -Location -Comment`, then `Set-Printer -RenderingMode BranchOffice` (Branch Office Direct Printing).
- Names are validated (same rules as the existing UNC check: share name without `\ / : * ? " < > |`, max 80; IP or DNS host name). All PowerShell goes through `PsCommand` parameters, never string building.
- Creating ports, drivers and printers works only when the print server is the machine ServerGuard runs on (the INF path is a path on that machine). A remote print server stays list-only, as today. *(builder's call)*
- Branch Office Direct Printing needs Windows 8 or later on the PC. Only the print job goes direct: the connection, the settings and the driver download still come from the head-office server over ZeroTier/VPN.
- The server usually cannot reach branch LAN IPs, so printer status seen from the server can read "offline": the UI labels it "status from the server".
- Delete printer from server: separate action with a confirmation that names the printer and says its assignments are removed too. Removing it from ServerGuard's list only (keeping it on the server) is also offered.

### Branch link
- `PrinterAssignment` and a new per-printer record keep `BranchId` (null = General). Printers already shared on the server that ServerGuard did not create show under General until the admin moves them to a branch.
- Manual share: "Add existing printer" with a UNC path and a branch; it is listed, assignable, and never created or deleted on its host. ServerGuard tries to read it (`Get-Printer -ComputerName`) for driver and status; if the host cannot be reached it is still saved, with a warning. *(builder's call)*

### Targeting (Group Policy Preferences item-level targeting)
All items stay in the user part (`SharedPrinter`, per-user connection), which is the only place GPP can add shared printers. **One GPP item per printer**, its assignments ORed in one filter collection (so a printer assigned twice to the same user is not removed while one assignment still matches); the default flag is a separate item per printer+default targets. *(builder's call)* Kinds:

| Kind | Filter | Meaning |
|---|---|---|
| everyone | none | every user |
| branch | `FilterOrgUnit` on the branch computer OU, `userContext="0"` | anyone signing in on a PC of that branch |
| computer | `FilterComputer` NETBIOS name | anyone signing in on that PC |
| computerGroup | `FilterGroup` with the group SID, `userContext="0"` | PCs in that AD group |
| user | `FilterUser` name + SID | that user on any PC |
| userGroup | `FilterGroup` `userContext="1"` (today's "group") | members of the group |
| userOu | `FilterOrgUnit` `userContext="1"` (today's "ou") | users in the OU |

- **Branch printers stay in their branch (admin's decision).** Any assignment of a printer that belongs to a branch also requires the PC to be in that branch's computer OU: the item's filters are `(assignment targets ORed) AND FilterOrgUnit(branch OU, userContext="0")`. So a user of branch A signing in at branch B never gets A's printers (same LAN IP could be another printer there). General printers (no branch) follow the user anywhere. A branch printer needs its branch to have an OU.
- A branch without an OU cannot be a target (the form says so and points to Branches).
- Items use action **Update** (`U`), not Replace, so a connection the user already made by hand to the same printer is not deleted and recreated on every refresh. *(builder's call)*
- Items get `removePolicy="1"` ("remove when no longer applied"), so a user who moves branch or loses the assignment loses that printer. Printers installed by hand are never touched: `deleteAll="0"` and only ServerGuard's own items carry removePolicy. Known limit: if a user connected by hand to the very same `\\server\printer` that ServerGuard assigned, and the assignment later stops applying, that connection is removed too (GPP matches by path); the UI says so.
- Existing assignments keep working: stored `group` reads as `userGroup`, `ou` as `userOu`.
- Default printer: per assignment, as today. Deploy also sets the user policy "Turn off Windows default printer management" in the same GPO, otherwise Windows 10/11 overrides the default. The UI says the default is re-applied at each refresh. *(builder's call)* If two assignments for the same user both say default, the last applied wins (GPP order); the UI warns when a target already has a default.

### Deploy
- "Deploy" writes Printers.xml and bumps the GPO version, as today. The driver setting below replaces today's "allow server drivers" switch (stored value carries over); its server list includes the print server and every manual share host.
- **Drivers for users who are not admins (admin's decision: opt-in switch).** Since PrintNightmare (KB5005652) Windows sets `RestrictDriverInstallationToAdministrators=1`, so a user-context connection fails on a PC that lacks the driver, whatever Package Point and Print says. Deploy gets a switch "Let users install printer drivers from ServerGuard's print servers only", **off by default**. When on, the GPO sets in the computer part:
  - `HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint`: `RestrictDriverInstallationToAdministrators=0`, `Restricted=1`, `TrustedServers=1`, `ServerList=<print server and manual share hosts, ';'-separated>`, `NoWarningNoElevationOnInstall=0`, `UpdatePromptSettings=0`;
  - Package Point and Print approved servers, as today (`PackagePointAndPrintOnly=1`, `PackagePointAndPrintServerList=1`, `ListofServers`).
  The switch shows plainly what it allows (users may install drivers, from these servers only) and the risk. When off, the page says printers only work on PCs that already have the driver. Turning it off removes those values. Audited in `printers.deploy`.
- After deploy, an optional "Refresh now" sends the existing agent `gpupdate` command to the agents of the targeted branch/computers.

### Audit
`printers.create`, `printers.delete`, `printers.driver.install`, `printers.register` (manual share), plus existing `printers.assign`, `printers.unassign`, `printers.deploy`.

### UI (Network > Printers)
- Header: print server, deploy status, Deploy button, drivers setting.
- One section per branch (and General): its printers (name, IP, driver, status from the server) with Add printer / Add existing printer, and under each printer its assignments with an Add assignment form (kind, then the matching picker: branch is implied, computer and user by search, groups and OUs from AD).
- Arabic and English strings.

## Left to the builder
- Exact record and endpoint names, how the branch list is read (JoinService), and the AD lookups for computer/user SIDs.
- Tests: Printers.xml for every target kind (pure), port naming, validation of names, IP and INF path.
