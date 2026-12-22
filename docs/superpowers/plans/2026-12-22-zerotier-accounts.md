# ZeroTier Accounts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Several ZeroTier Central accounts, each with one encrypted token, that central networks reference; discover an account's networks and add them with one click.

**Architecture:** New `ZeroTierAccount` list in `join/zerotier-accounts.json`, managed by a new partial of `JoinService`. Central networks get `AccountId`; their controller token comes from the account. Migration on first read turns existing per-network tokens into accounts (deduplicated by token value). New `IZeroTierAccountApi` (implemented by `ZeroTierCentral`) lists an account's networks.

**Tech Stack:** .NET 10, xUnit, React + MUI 7 + react-query, i18next (ar/en).

**Spec:** `docs/superpowers/specs/2026-12-22-zerotier-accounts-design.md`

## Global Constraints

- Tokens only through `SecretBox.Protect/Unprotect`; no view, log or audit text contains a token.
- Example data only (contoso, 10.147.17.x); no real network IDs.
- `dotnet build ServerGuard.slnx` 0 warnings; tsc, eslint, vite build clean. Do not commit.

## Review Focus

- Upgrading with two networks sharing one token yields one account and both networks still have a working controller.
- Upgrading with a central network that had no token: no account, network kept, `AccountId` null.
- Old API shape (central + `Token`, no `AccountId`) still works: reuses an account with the same token or creates one.
- Deleting an account in use is refused; deleting an unused one works.
- Adding the same token twice as a second account is refused.

---

### Task 1: Backend accounts, migration, discovery

**Files:**
- Create: `src/ServerGuard.Infrastructure/Join/JoinService.ZeroTierAccounts.cs` (partial `JoinService`, models)
- Modify: `src/ServerGuard.Infrastructure/Join/JoinService.cs` (partial, `ZeroTierNetwork.AccountId`, view/update records, `Controller`, load path, ctor param)
- Modify: `src/ServerGuard.Infrastructure/Join/ZeroTierController.cs` (`IZeroTierAccountApi`, `ZeroTierCentral.ListNetworksAsync`)
- Test: `tests/ServerGuard.Core.Tests/JoinTests.cs`

**Interfaces (produces):**
- `ZeroTierAccount { Guid Id; string Name; string? ProtectedToken }`
- `ZeroTierAccountView(Guid Id, string Name, bool HasToken, int Networks)`
- `ZeroTierAccountUpdate(string? Name, string? Token)`
- `ZtDiscoveredNetwork(string NetworkId, string? Name, int Members, Guid? AddedAs)`
- `interface IZeroTierAccountApi { Task<IReadOnlyList<ZtNetwork>> ListNetworksAsync(CancellationToken ct); }`
- JoinService: `ZeroTierAccounts()`, `ZeroTierAccountViews()`, `SaveZeroTierAccountAsync(Guid?, ZeroTierAccountUpdate, ct)`, `DeleteZeroTierAccountAsync(Guid, ct) -> bool` (throws InvalidOperationException when in use), `DiscoverZeroTierAsync(Guid accountId, ct) -> IReadOnlyList<ZtDiscoveredNetwork>`.
- Ctor: new last optional param `Func<string, IZeroTierAccountApi>? accountApiFactory = null` (token → API).
- `ZeroTierNetworkView` gains `Guid? AccountId` (last, default null); `ZeroTierNetworkUpdate` gains `Guid? AccountId = null`.

- [ ] Tests: `ZeroTier_tokens_migrate_into_accounts` (two networks same token + one different → 2 accounts, networks' ProtectedToken cleared, AccountId set, views have no token text); `ZeroTier_accounts_crud_and_rules` (create requires token, duplicate token refused, rename keeps token, delete in use throws, delete unused ok); `Central_network_with_token_and_no_account_reuses_or_creates_account`; `Discover_lists_account_networks_and_marks_added`.
- [ ] Run, see them fail; implement; run full `dotnet test ServerGuard.slnx`.

### Task 2: Endpoints

**Files:** Modify `src/ServerGuard.Api/Endpoints/JoinEndpoints.cs`.
- `GET /zerotier` adds `accounts`.
- `POST /zerotier/accounts`, `PUT /zerotier/accounts/{id}`, `DELETE /zerotier/accounts/{id}` (400 when in use), `GET /zerotier/accounts/{id}/networks`. Audit `join.zerotier.account.add|settings|delete` with the name only.

### Task 3: Web

**Files:** Modify `web/src/api.ts`, `web/src/pages/JoinDevices.tsx`, `web/src/i18n.ts`.
- ZeroTier tab: "ZeroTier accounts" card above networks: list (name, token saved chip, network count), add/edit dialog (name, token password field), delete confirm, "Networks" button opening a discovery dialog with Add per network (posts `{name, mode:'central', networkId, accountId}`).
- Network dialog: in central mode an Account select replaces the token field.
- Network card shows the account name chip for central networks.
- ar + en strings.

### Task 4: Verify

- dotnet build/test, tsc, eslint, vite build. Preview `serverguard-http` (5180) with `artifacts/dev-data` backed up and restored, Arabic RTL and English LTR screenshots.
