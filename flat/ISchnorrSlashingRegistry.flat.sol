// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

// src/interface/ISchnorrSlashingRegistry.sol

/// @title ISchnorrSlashingRegistry
/// @notice What `GasKillerSlasher` needs from an aggregate-Schnorr stake registry: the historical
///         aggregate key to attribute a signature to its signers, each operator's key, and a way to
///         penalize the operators it has proven guilty.
interface ISchnorrSlashingRegistry {
    /// @notice The aggregate key `X_all` of the operator set in force at `refBlock`: the set a
    ///         signature with that reference block was verified against.
    /// @dev Reverts for a block at or after the current one, or before the registry existed.
    function aggregateAt(uint256 refBlock) external view returns (uint256 x, uint256 y);

    /// @notice The public key of an operator identity, registered, exited or slashed. Keys never
    ///         change for an identity, which is `address(keccak256(x‖y))`.
    /// @dev Reverts for an identity that has never been registered.
    function operatorKey(address operator) external view returns (uint256 x, uint256 y);

    /// @notice Whether an identity has been slashed.
    function isSlashed(address operator) external view returns (bool);

    /// @notice Remove `ops` from the operator set and bar them from registering again.
    /// @dev Only the registry's configured slasher may call it.
    function slash(address[] calldata ops) external;
}
