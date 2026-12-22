# ZeroTier accounts (several API tokens)

Status: approved 2026-12-22.

## Why

The user will run several ZeroTier Central accounts (each free account caps devices), and wants every network of
every account usable in ServerGuard without typing the same token again per network.

## What exists (1.17.0)

Several networks already work side by side (`join/zerotier-networks.json`), each with its own encrypted token
(`ZeroTierNetwork.ProtectedToken`, `HasToken` in the view). Missing: an account concept (one token for many networks)
and a way to list an account's networks.

## Design

- **Accounts** (`join/zerotier-accounts.json`): `Id`, `Name` (user-chosen), `ProtectedToken` (secrets.Protect, like
  other secrets). The view returns `HasToken` only; the token never goes back to the web app. Central accounts only.
- **Networks** in "central" mode reference an account (`AccountId`) instead of holding a token. "manual" and
  "selfHosted" stay as they are (self-hosted keeps its own authtoken).
- **Discover**: per account, list its networks from Central (`GET /network`): name, ID, member count, and whether it is
  already added; add one with one click.
- **Test** an account: calls the API and reports OK / token rejected and the network count.
- **Migration** on first read: every central network with a token becomes an account; networks whose tokens decrypt to
  the same value share one account, named after the first network. Nothing to re-enter; branches, join commands,
  members and approval keep working.
- **Same network ID in two accounts**: network IDs are globally unique, so this only happens for a network shared
  between accounts. It is stored once (existing duplicate check) and stays on the account it was added from; the user
  can switch its account.
- **Delete account**: refused while networks use it.

## Approaches considered

1. Keep per-network tokens, add a "copy token from network" helper: least work, but still no discovery, and a changed
   token must be edited everywhere.
2. **Accounts list referenced by networks (picked)**: one token per account, discovery, clean migration.
3. Accounts that auto-sync all their networks: no choice of which networks are used, and surprise networks appear in
   branch join options. Rejected.

## Left to the builder

Endpoint shapes, UI layout inside the ZeroTier tab, i18n wording (Arabic + English), tests for migration, discovery,
token secrecy and delete rules.
