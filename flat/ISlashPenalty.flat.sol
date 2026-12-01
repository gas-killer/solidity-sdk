// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

// src/slashing/ISlashPenalty.sol

/// @title ISlashPenalty
/// @notice Optional economic penalty `GasKillerSlasher` applies after the registry has ejected
///         and barred the guilty operators. The MVP ships with none: a slash removes operators
///         from the set and takes no funds. A bond vault or a restaking adapter (for example one
///         calling EigenLayer's `AllocationManager.slashOperator`) plugs in here without touching
///         the evidence checks.
interface ISlashPenalty {
    /// @dev Called once per operator and digest: `operators` leaves out any already slashed for
    ///      `digest`. It can include operators already slashed for another digest. A revert here
    ///      is caught and reported as `PenaltyFailed`; the operators stay ejected either way.
    /// @param operators the operator identities proven to have signed `digest`.
    /// @param digest    the fraudulent digest they signed.
    function onSlash(address[] calldata operators, bytes32 digest) external;
}
