// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

// src/libraries/TransitionDigest.sol

/// @title TransitionDigest
/// @notice The single-transition digest an operator quorum signs, shared by `GasKillerSDK`,
///         `NestedFrames.rootLeaf` and `GasKillerSlasher` so the three can never drift apart.
///
/// @dev The digest is
///      `sha256(abi.encode(VERSION, transitionIndex, chainId, target, targetFunction, inputsHash, storageUpdates))`
///      for a transition settled with no ETH, and the same with `value` appended for one settled
///      with `value` wei.
///
///      `VERSION` keeps these apart from every earlier encoding. Without it, the no-ETH head here
///      (six words) is as long as v0.2.0's with-ETH head, and the two are byte-identical when
///      `inputsHash` and the old `value` are both `0xc0`, the `storageUpdates` offset: a v0.2.0
///      signature over a 192-wei transition would settle here with no ETH. No earlier encoding
///      starts with a word equal to `VERSION`, since each starts with a transition index. The two
///      encodings here can't collide with each other: their heads differ in length, so the word
///      after `inputsHash` is `0xe0` in one and `0x100` in the other.
///
///      `inputsHash` commits the quorum to the inputs it executed, so a signed transition can be
///      re-executed by anyone holding the preimage and, if the result differs, attributed to its
///      signers (see `GasKillerSlasher`):
///      `inputsHash = keccak256(abi.encode(caller, anchorBlockNumber, anchorBlockHash, keccak256(calldata),
///      gasLimit, blockGasLimit, authorizationsHash))`
///
///      - `caller` is the `msg.sender` the call was traced with.
///      - `anchorBlockNumber` / `anchorBlockHash` name the state the call was traced against.
///        The hash lets a challenger tell a reorged anchor (no fault) apart from a wrong trace.
///      - `calldata` is the full calldata, selector included.
///      - `gasLimit` / `blockGasLimit` are the transaction and block gas limits the call was
///        traced under; zero means the anchor chain's own. A trace's result can depend on its gas,
///        so a replay must run under the same limits to reproduce it.
///      - `authorizationsHash` commits to the EIP-7702 authorizations the call was traced with
///        (see `authorizationsHash`), zero for none: they set accounts' code before the call
///        runs, so a replay without them runs different code.
///
///      Settlement checks only that `inputsHash` isn't zero, so a signer that forgets it fails
///      loudly. Nothing else about it is checked on-chain until a slashing authority presents
///      its preimage, or slashes the signers of one that no honest trace opens.
/// @notice An EIP-7702 authorization tuple, as signed: `[chainId, address, nonce, yParity, r, s]`.
struct Authorization {
    uint256 chainId;
    address delegate;
    uint64 nonce;
    uint8 yParity;
    uint256 r;
    uint256 s;
}

library TransitionDigest {
    /// @notice First word of every digest: `keccak256("gas-killer/transition-digest/v0.3.0")`.
    bytes32 internal constant VERSION = 0x759240d1f4b5ca8d389d48ae09f09f59bf07e4fe7c14e2e8b5b74d5e5796d7d4;

    /// @notice The commitment to a transition's execution inputs.
    function inputsHash(
        address caller,
        uint256 anchorBlockNumber,
        bytes32 anchorBlockHash,
        bytes32 calldataHash,
        uint256 gasLimit,
        uint256 blockGasLimit,
        bytes32 authorizationsHash_
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                caller, anchorBlockNumber, anchorBlockHash, calldataHash, gasLimit, blockGasLimit, authorizationsHash_
            )
        );
    }

    /// @notice The commitment to an EIP-7702 authorization list, in signed order:
    ///         `keccak256(abi.encode(authorizations))`, or zero for an empty list.
    function authorizationsHash(Authorization[] calldata authorizations) internal pure returns (bytes32) {
        if (authorizations.length == 0) return bytes32(0);
        return keccak256(abi.encode(authorizations));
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
            return sha256(abi.encode(VERSION, transitionIndex, chainId, target, targetFunction, inputs, storageUpdates));
        }
        return
            sha256(abi.encode(VERSION, transitionIndex, chainId, target, targetFunction, inputs, storageUpdates, value));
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
            return sha256(abi.encode(VERSION, transitionIndex, chainId, target, targetFunction, inputs, storageUpdates));
        }
        return
            sha256(abi.encode(VERSION, transitionIndex, chainId, target, targetFunction, inputs, storageUpdates, value));
    }
}
