// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

/// @dev A stand-in `inputsHash` for tests that don't trace a real call. Settlement rejects zero
///      (`MissingInputsHash`), and the value is otherwise opaque on-chain, so any non-zero
///      constant will do.
bytes32 constant TEST_INPUTS = keccak256("gas-killer test inputs");
