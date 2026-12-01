// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

// src/libraries/TransitionDigest.sol

/// @title TransitionDigest
/// @notice The single-transition digest an operator quorum signs, shared by `GasKillerSDK`,
///         `NestedFrames.rootLeaf` and `GasKillerSlasher` so the three can never drift apart.
///
/// @dev The digest is
///      `sha256(abi.encode(transitionIndex, chainId, target, targetFunction, inputsHash, storageUpdates))`
///      for a transition settled with no ETH, and the same with `value` appended for one settled
///      with `value` wei. The two encodings cannot collide because their heads differ in length.
///
///      `inputsHash` commits the quorum to the inputs it executed, so a signed transition can be
///      re-executed by anyone holding the preimage and, if the result differs, attributed to its
///      signers (see `GasKillerSlasher`):
///      `inputsHash = keccak256(abi.encode(caller, anchorBlockNumber, anchorBlockHash, keccak256(calldata)))`
///
///      - `caller` is the `msg.sender` the call was traced with.
///      - `anchorBlockNumber` / `anchorBlockHash` name the state the call was traced against.
///        The hash lets a challenger tell a reorged anchor (no fault) apart from a wrong trace.
///      - `calldata` is the full calldata, selector included.
///
///      Settlement checks only that `inputsHash` isn't zero, so a signer that forgets it fails
///      loudly. Nothing else about it is checked on-chain until a slashing authority presents
///      its preimage, or slashes the signers of one that no honest trace opens.
library TransitionDigest {
    /// @notice The commitment to a transition's execution inputs.
    function inputsHash(address caller, uint256 anchorBlockNumber, bytes32 anchorBlockHash, bytes32 calldataHash)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(caller, anchorBlockNumber, anchorBlockHash, calldataHash));
    }

    /// @notice The digest, for `storageUpdates` held in calldata (the settlement hot path).
    function digestCalldata(
        uint256 transitionIndex,
        uint256 chainId,
        address target,
        bytes4 targetFunction,
        bytes32 inputs,
        bytes calldata storageUpdates,
        uint256 value
    ) internal pure returns (bytes32) {
        if (value == 0) {
            return sha256(abi.encode(transitionIndex, chainId, target, targetFunction, inputs, storageUpdates));
        }
        return sha256(abi.encode(transitionIndex, chainId, target, targetFunction, inputs, storageUpdates, value));
    }

    /// @notice The digest, for `storageUpdates` held in memory. Byte-identical to `digestCalldata`.
    function digest(
        uint256 transitionIndex,
        uint256 chainId,
        address target,
        bytes4 targetFunction,
        bytes32 inputs,
        bytes memory storageUpdates,
        uint256 value
    ) internal pure returns (bytes32) {
        if (value == 0) {
            return sha256(abi.encode(transitionIndex, chainId, target, targetFunction, inputs, storageUpdates));
        }
        return sha256(abi.encode(transitionIndex, chainId, target, targetFunction, inputs, storageUpdates, value));
    }
}
