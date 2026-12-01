// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

// src/interface/IGasKillerValueBound.sol

/// @title IGasKillerValueBound
/// @notice Reported by consumers whose settlement digest binds `msg.value`.
/// @dev `type(IGasKillerSDK).interfaceId` didn't move when the digest started binding the value,
///      so this ID is what tells such a consumer apart from one built on an older SDK, which
///      accepts a value-bearing signature with any `msg.value`. Single-function, so the ID is the
///      `getMessageHashWithValue` selector. The `IGasKillerSDK` ID did move later, twice: to
///      `0x57a9b002` in v0.2.0, when `verifyAndUpdate` stopped taking the digest, and to
///      `0xe7de2554` in v0.3.0, when the digest started binding `inputsHash`. Every consumer that
///      reports either binds the value and reports this interface too.
///
///      This ID moved in v0.3.0 as well, because `getMessageHashWithValue` gained `inputsHash`:
///      it is `0xec81296d` from v0.3.0 and `0x0fd29ece` before. Probe for both.
interface IGasKillerValueBound {
    /// @notice The digest the quorum signs for a transition settled with `value` wei.
    function getMessageHashWithValue(
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        bytes calldata storageUpdates,
        uint256 value
    ) external view returns (bytes32);
}
