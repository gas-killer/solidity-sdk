# CLAUDE.md: gas-killer/solidity-sdk

On-chain half of Gas Killer: `GasKillerSDK`, `GasKillerNestedSDK`, `SchnorrStakeRegistry` and
extensions. Maintainers with access to the private `gas-killer/roadmap` repo should read its `CLAUDE.md`
first for project-wide context. This repo's
README is the reference for verification, operator-set changes, value and nested settlement, and
protected storage.

## Commands

```bash
forge fmt --check
forge build --sizes
forge test -vvv
FOUNDRY_PROFILE=gas forge test -vv     # gas benchmarks in bench/
```

CI also flattens every contract into `flat/` and builds those with and without `--via-ir`. A bot
commits the regenerated `flat/` files, so expect large flat diffs in PRs.

## Rules

- **Unaudited.** Never describe it as safe for production.
- **`evm_version = cancun`.** `TransitionGuard` and nested settlement require EIP-1153 with no fallback.
- **The signed digest is shared with `service`.** On `main` it is
  `sha256(abi.encode(transitionIndex, chainid, address(this), targetFunction, storageUpdates[, value]))`
  (`GasKillerSDK.sol` natspec). Changing it, or the `StateUpdate` encoding, requires matching changes in
  `service` and `gas-analyzer` and a coordinated redeploy.
- **Interface IDs are checked by the router** (targets must report the v0.2.0 interface). Interface changes need
  a version bump and lockstep service changes.
- **Integrators pin release tags.** The last live router served v0.2.0 targets (the service has been dormant since 2026-12-11), and `main` is ahead of that.
- Any operator-set change invalidates in-flight signatures (single cached aggregate key). That's by design.

## Open work touching this repo

Slashing MVP (#130, SDK v0.3.0, deliberately unmerged, tagged `slashing-mvp`), older slashing PRs
(#29, #30, #46, #66, #73, #75), examples (#51, #53, #54) and LLM/sharding (#55–#57), the
gkvm DX stack (#85, #91–#100, stacked on #86 and #56). Slashing and gkvm are postponed. Internal notes:
`gas-killer/roadmap`, `prs/`.
