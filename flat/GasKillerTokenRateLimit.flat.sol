// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.0 ^0.8.27;

// lib/openzeppelin-contracts/contracts/utils/introspection/IERC165.sol

// OpenZeppelin Contracts v4.4.1 (utils/introspection/IERC165.sol)

/**
 * @dev Interface of the ERC165 standard, as defined in the
 * https://eips.ethereum.org/EIPS/eip-165[EIP].
 *
 * Implementers can declare support of contract interfaces, which can then be
 * queried by others ({ERC165Checker}).
 *
 * For an implementation, see {ERC165}.
 */
interface IERC165 {
    /**
     * @dev Returns true if this contract implements the interface defined by
     * `interfaceId`. See the corresponding
     * https://eips.ethereum.org/EIPS/eip-165#how-interfaces-are-identified[EIP section]
     * to learn more about how these ids are created.
     *
     * This function call must use less than 30 000 gas.
     */
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

// lib/openzeppelin-contracts/contracts/token/ERC20/IERC20.sol

// OpenZeppelin Contracts (last updated v4.9.0) (token/ERC20/IERC20.sol)

/**
 * @dev Interface of the ERC20 standard as defined in the EIP.
 */
interface IERC20 {
    /**
     * @dev Emitted when `value` tokens are moved from one account (`from`) to
     * another (`to`).
     *
     * Note that `value` may be zero.
     */
    event Transfer(address indexed from, address indexed to, uint256 value);

    /**
     * @dev Emitted when the allowance of a `spender` for an `owner` is set by
     * a call to {approve}. `value` is the new allowance.
     */
    event Approval(address indexed owner, address indexed spender, uint256 value);

    /**
     * @dev Returns the amount of tokens in existence.
     */
    function totalSupply() external view returns (uint256);

    /**
     * @dev Returns the amount of tokens owned by `account`.
     */
    function balanceOf(address account) external view returns (uint256);

    /**
     * @dev Moves `amount` tokens from the caller's account to `to`.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * Emits a {Transfer} event.
     */
    function transfer(address to, uint256 amount) external returns (bool);

    /**
     * @dev Returns the remaining number of tokens that `spender` will be
     * allowed to spend on behalf of `owner` through {transferFrom}. This is
     * zero by default.
     *
     * This value changes when {approve} or {transferFrom} are called.
     */
    function allowance(address owner, address spender) external view returns (uint256);

    /**
     * @dev Sets `amount` as the allowance of `spender` over the caller's tokens.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * IMPORTANT: Beware that changing an allowance with this method brings the risk
     * that someone may use both the old and the new allowance by unfortunate
     * transaction ordering. One possible solution to mitigate this race
     * condition is to first reduce the spender's allowance to 0 and set the
     * desired value afterwards:
     * https://github.com/ethereum/EIPs/issues/20#issuecomment-263524729
     *
     * Emits an {Approval} event.
     */
    function approve(address spender, uint256 amount) external returns (bool);

    /**
     * @dev Moves `amount` tokens from `from` to `to` using the
     * allowance mechanism. `amount` is then deducted from the caller's
     * allowance.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * Emits a {Transfer} event.
     */
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

// src/interface/IGasKillerSDKBatch.sol

/// @notice One independently quorum-signed state transition, as submitted to
///         `verifyAndUpdateBatch`. The arguments of `IGasKillerSDK.verifyAndUpdate` plus the
///         `value` it would have been sent with, so the signed digest is the same either way
///         and the off-chain signing path does not know or care whether a transition settles
///         alone or in a batch.
struct TaskSubmission {
    uint32 referenceBlockNumber;
    bytes storageUpdates;
    uint256 transitionIndex;
    bytes4 targetFunction;
    bytes32 inputsHash;
    uint256 s;
    address Raddr;
    address[] nonSigners;
    uint256 value;
}

/// @title IGasKillerSDKBatch
/// @notice Optional batching + in-transition-latch extension of `IGasKillerSDK`.
/// @dev Kept separate from `IGasKillerSDK` on purpose: that interface is
///      deliberately single-function so `type(IGasKillerSDK).interfaceId` equals
///      the `verifyAndUpdate` selector, which the router's ERC-165 preflight probes.
///      Contracts supporting this extension report **both** interface IDs.
///
///      Batching amortizes the per-transaction fixed costs across N transitions: the
///      21,000 intrinsic, the cold-access warm-up of the registry account + its aggregate
///      key/weight/watermark slots, and the SDK's own config slots — everything after the
///      first sub-transition runs at warm-access prices (measured: the registry verify
///      alone drops from ~17.0k cold to ~6.5k warm at full participation).
///
///      Batch assemblers (the off-chain router composing `submissions`) should be aware
///      that `StateChangeHandlerLib`'s `CALL` update gives its target the gas the trace gave
///      it, often all that's left. A greedy or griefing CALL target in an early
///      sub-transition can consume enough gas to starve every later sub-transition, reverting
///      the whole (atomic) batch — no partial-state hazard, since it's all-or-nothing, but
///      it does nullify the amortization this extension exists for. Ordering submissions
///      with untrusted CALL targets last, or excluding them from batches entirely, avoids
///      this.
interface IGasKillerSDKBatch {
    /// @notice Verify and apply a sequence of independently signed state transitions.
    /// @dev Transitions apply in calldata order with consecutive `transitionIndex`es.
    ///      Submissions whose index is already settled are skipped (front-run/redelivery
    ///      tolerance — settlement is permissionless, so without the skip one lifted
    ///      submission settled standalone would revert the whole batch); an index gap or
    ///      any failing applied sub-transition reverts the whole batch. The in-transition
    ///      latch is held across the entire batch.
    ///
    ///      Payable. Each submission's digest binds its own `value`, and `msg.value` must cover
    ///      the sum over the submissions actually applied. A skipped (already-settled)
    ///      submission adds nothing to that sum. The surplus, such as a front-run item's
    ///      share, is refunded to `msg.sender`; a sender that can't accept ETH leaves it in
    ///      the contract instead of reverting the batch.
    /// @param submissions The transitions to apply, in order.
    function verifyAndUpdateBatch(TaskSubmission[] calldata submissions) external payable;

    /// @notice True while a state transition (or batch) is being applied — external
    ///         readers should treat mid-transition state as unsigned and fail closed.
    function inTransition() external view returns (bool);
}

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

// src/interface/ISchnorrStakeRegistry.sol

/// @title ISchnorrStakeRegistry
/// @notice Verification surface the `GasKillerSDK` depends on. Kept minimal (and
///         separate from the concrete registry) so the SDK can be unit-tested against a
///         mock, mirroring how `GasKillerSDK` depends on ERC-1271 `isValidSignature`.
interface ISchnorrStakeRegistry {
    /// @notice Verify an aggregate Schnorr quorum signature over `message`.
    /// @param message     the signed 32-byte task digest.
    /// @param s           aggregate response scalar.
    /// @param Raddr       aggregate nonce address `address(R)`.
    /// @param nonSigners  operator identities that did not sign, strictly ascending.
    /// @param refBlock    reference block; must be `>= effectiveBlock` and `< block.number`.
    function isValidSignature(
        bytes32 message,
        uint256 s,
        address Raddr,
        address[] calldata nonSigners,
        uint256 refBlock
    ) external view returns (bool);
}

// lib/openzeppelin-contracts/contracts/utils/cryptography/MerkleProof.sol

// OpenZeppelin Contracts (last updated v4.9.0) (utils/cryptography/MerkleProof.sol)

/**
 * @dev These functions deal with verification of Merkle Tree proofs.
 *
 * The tree and the proofs can be generated using our
 * https://github.com/OpenZeppelin/merkle-tree[JavaScript library].
 * You will find a quickstart guide in the readme.
 *
 * WARNING: You should avoid using leaf values that are 64 bytes long prior to
 * hashing, or use a hash function other than keccak256 for hashing leaves.
 * This is because the concatenation of a sorted pair of internal nodes in
 * the merkle tree could be reinterpreted as a leaf value.
 * OpenZeppelin's JavaScript library generates merkle trees that are safe
 * against this attack out of the box.
 */
library MerkleProof {
    /**
     * @dev Returns true if a `leaf` can be proved to be a part of a Merkle tree
     * defined by `root`. For this, a `proof` must be provided, containing
     * sibling hashes on the branch from the leaf to the root of the tree. Each
     * pair of leaves and each pair of pre-images are assumed to be sorted.
     */
    function verify(bytes32[] memory proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        return processProof(proof, leaf) == root;
    }

    /**
     * @dev Calldata version of {verify}
     *
     * _Available since v4.7._
     */
    function verifyCalldata(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        return processProofCalldata(proof, leaf) == root;
    }

    /**
     * @dev Returns the rebuilt hash obtained by traversing a Merkle tree up
     * from `leaf` using `proof`. A `proof` is valid if and only if the rebuilt
     * hash matches the root of the tree. When processing the proof, the pairs
     * of leafs & pre-images are assumed to be sorted.
     *
     * _Available since v4.4._
     */
    function processProof(bytes32[] memory proof, bytes32 leaf) internal pure returns (bytes32) {
        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            computedHash = _hashPair(computedHash, proof[i]);
        }
        return computedHash;
    }

    /**
     * @dev Calldata version of {processProof}
     *
     * _Available since v4.7._
     */
    function processProofCalldata(bytes32[] calldata proof, bytes32 leaf) internal pure returns (bytes32) {
        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            computedHash = _hashPair(computedHash, proof[i]);
        }
        return computedHash;
    }

    /**
     * @dev Returns true if the `leaves` can be simultaneously proven to be a part of a merkle tree defined by
     * `root`, according to `proof` and `proofFlags` as described in {processMultiProof}.
     *
     * CAUTION: Not all merkle trees admit multiproofs. See {processMultiProof} for details.
     *
     * _Available since v4.7._
     */
    function multiProofVerify(
        bytes32[] memory proof,
        bool[] memory proofFlags,
        bytes32 root,
        bytes32[] memory leaves
    ) internal pure returns (bool) {
        return processMultiProof(proof, proofFlags, leaves) == root;
    }

    /**
     * @dev Calldata version of {multiProofVerify}
     *
     * CAUTION: Not all merkle trees admit multiproofs. See {processMultiProof} for details.
     *
     * _Available since v4.7._
     */
    function multiProofVerifyCalldata(
        bytes32[] calldata proof,
        bool[] calldata proofFlags,
        bytes32 root,
        bytes32[] memory leaves
    ) internal pure returns (bool) {
        return processMultiProofCalldata(proof, proofFlags, leaves) == root;
    }

    /**
     * @dev Returns the root of a tree reconstructed from `leaves` and sibling nodes in `proof`. The reconstruction
     * proceeds by incrementally reconstructing all inner nodes by combining a leaf/inner node with either another
     * leaf/inner node or a proof sibling node, depending on whether each `proofFlags` item is true or false
     * respectively.
     *
     * CAUTION: Not all merkle trees admit multiproofs. To use multiproofs, it is sufficient to ensure that: 1) the tree
     * is complete (but not necessarily perfect), 2) the leaves to be proven are in the opposite order they are in the
     * tree (i.e., as seen from right to left starting at the deepest layer and continuing at the next layer).
     *
     * _Available since v4.7._
     */
    function processMultiProof(
        bytes32[] memory proof,
        bool[] memory proofFlags,
        bytes32[] memory leaves
    ) internal pure returns (bytes32 merkleRoot) {
        // This function rebuilds the root hash by traversing the tree up from the leaves. The root is rebuilt by
        // consuming and producing values on a queue. The queue starts with the `leaves` array, then goes onto the
        // `hashes` array. At the end of the process, the last hash in the `hashes` array should contain the root of
        // the merkle tree.
        uint256 leavesLen = leaves.length;
        uint256 totalHashes = proofFlags.length;

        // Check proof validity.
        require(leavesLen + proof.length - 1 == totalHashes, "MerkleProof: invalid multiproof");

        // The xxxPos values are "pointers" to the next value to consume in each array. All accesses are done using
        // `xxx[xxxPos++]`, which return the current value and increment the pointer, thus mimicking a queue's "pop".
        bytes32[] memory hashes = new bytes32[](totalHashes);
        uint256 leafPos = 0;
        uint256 hashPos = 0;
        uint256 proofPos = 0;
        // At each step, we compute the next hash using two values:
        // - a value from the "main queue". If not all leaves have been consumed, we get the next leaf, otherwise we
        //   get the next hash.
        // - depending on the flag, either another value from the "main queue" (merging branches) or an element from the
        //   `proof` array.
        for (uint256 i = 0; i < totalHashes; i++) {
            bytes32 a = leafPos < leavesLen ? leaves[leafPos++] : hashes[hashPos++];
            bytes32 b = proofFlags[i]
                ? (leafPos < leavesLen ? leaves[leafPos++] : hashes[hashPos++])
                : proof[proofPos++];
            hashes[i] = _hashPair(a, b);
        }

        if (totalHashes > 0) {
            unchecked {
                return hashes[totalHashes - 1];
            }
        } else if (leavesLen > 0) {
            return leaves[0];
        } else {
            return proof[0];
        }
    }

    /**
     * @dev Calldata version of {processMultiProof}.
     *
     * CAUTION: Not all merkle trees admit multiproofs. See {processMultiProof} for details.
     *
     * _Available since v4.7._
     */
    function processMultiProofCalldata(
        bytes32[] calldata proof,
        bool[] calldata proofFlags,
        bytes32[] memory leaves
    ) internal pure returns (bytes32 merkleRoot) {
        // This function rebuilds the root hash by traversing the tree up from the leaves. The root is rebuilt by
        // consuming and producing values on a queue. The queue starts with the `leaves` array, then goes onto the
        // `hashes` array. At the end of the process, the last hash in the `hashes` array should contain the root of
        // the merkle tree.
        uint256 leavesLen = leaves.length;
        uint256 totalHashes = proofFlags.length;

        // Check proof validity.
        require(leavesLen + proof.length - 1 == totalHashes, "MerkleProof: invalid multiproof");

        // The xxxPos values are "pointers" to the next value to consume in each array. All accesses are done using
        // `xxx[xxxPos++]`, which return the current value and increment the pointer, thus mimicking a queue's "pop".
        bytes32[] memory hashes = new bytes32[](totalHashes);
        uint256 leafPos = 0;
        uint256 hashPos = 0;
        uint256 proofPos = 0;
        // At each step, we compute the next hash using two values:
        // - a value from the "main queue". If not all leaves have been consumed, we get the next leaf, otherwise we
        //   get the next hash.
        // - depending on the flag, either another value from the "main queue" (merging branches) or an element from the
        //   `proof` array.
        for (uint256 i = 0; i < totalHashes; i++) {
            bytes32 a = leafPos < leavesLen ? leaves[leafPos++] : hashes[hashPos++];
            bytes32 b = proofFlags[i]
                ? (leafPos < leavesLen ? leaves[leafPos++] : hashes[hashPos++])
                : proof[proofPos++];
            hashes[i] = _hashPair(a, b);
        }

        if (totalHashes > 0) {
            unchecked {
                return hashes[totalHashes - 1];
            }
        } else if (leavesLen > 0) {
            return leaves[0];
        } else {
            return proof[0];
        }
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? _efficientHash(a, b) : _efficientHash(b, a);
    }

    function _efficientHash(bytes32 a, bytes32 b) private pure returns (bytes32 value) {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, a)
            mstore(0x20, b)
            value := keccak256(0x00, 0x40)
        }
    }
}

// src/StateTracker.sol

/// @title StateTracker
/// @notice Tracks the number of state transitions that have occurred in a contract
/// @dev Uses a precomputed ERC-7201-style storage slot to store the transition counter.
///      The slot is computed as: `keccak256("gasKiller.stateTracker") - 1`
///
///      Inherit this contract to enable Gas Killer state-transition tracking.
contract StateTracker {
    /// @notice Precomputed storage slot for the state transition counter
    /// @dev Computed as `keccak256("gasKiller.stateTracker") - 1`
    bytes32 internal constant STATE_TRACKER_STORAGE_LOCATION =
        0xdebfdfd5a50ad117c10898d68b5ccf0893c6b40d4f443f902e2e7646601bdeaf;

    /// @notice Increment the state transition counter before executing the modified function
    /// @dev Apply this modifier to any function that constitutes a tracked state transition.
    ///      Steps: load current count → increment by 1 → store → execute function body.
    modifier trackState() {
        assembly {
            let count := sload(STATE_TRACKER_STORAGE_LOCATION)
            sstore(STATE_TRACKER_STORAGE_LOCATION, add(0x01, count))
        }
        _;
    }

    /// @notice Return the current number of state transitions that have occurred
    /// @return count The total number of tracked state transitions
    function stateTransitionCount() public view returns (uint256 count) {
        assembly {
            count := sload(STATE_TRACKER_STORAGE_LOCATION)
        }
    }
}

// src/libraries/StorageGuard.sol

/// @title StorageGuard
/// @notice Checks a signed program's `STORE` writes against a denylist of protected storage
///         ranges, so a quorum-signed update cannot overwrite slots such as an `Ownable` owner,
///         the `StateTracker` counter, the SDK's own configuration or EIP-1967 proxy slots. The
///         SDK protects its own counter and configuration and, behind a proxy, the EIP-1967 slots;
///         anything else is protected only if the consumer lists it in `_protectedRanges`.
///         `StateChangeHandlerLib._run` calls `advance` right before every STORE executes.
/// @dev The list denies rather than allows. Honest writes to mappings and dynamic arrays land on
///      keccak-derived slots spread across the whole slot space, which an allowlist of ranges
///      cannot express, while every slot worth protecting is known at compile time. Reaching a
///      protected slot from an honest write would take a keccak preimage, so a hit means the
///      program is malicious and the whole program is rejected.
///
///      Ranges are inclusive `[start, end]` intervals, strictly ascending and non-overlapping.
///      **`advance` assumes this and does not check it**: an unsorted or overlapping list fails
///      open, silently letting writes to protected slots through. Run `validateRanges` once on the
///      list; `GasKillerSDK` does so in its constructor. Validating on every write would cost
///      O(k) per write, more than the check itself.
///
///      A write to a protected range is rejected when it would change a protected bit, and allowed
///      when it leaves every protected bit as it is in storage. `mask` is `FULL` to protect the
///      whole slot. A narrower mask protects only some bits of one packed slot. Allowing writes
///      that change nothing is what lets the SDK protect its own transition counter: gas-analyzer
///      copies the counter's new value into every program as a STORE, and `trackState` has usually
///      written that same value by the time the program runs. The counter also accepts a bounded
///      move forward, for tracked functions that bump it more than once (`COUNTER_SLOT`).
///      Deciding costs one SLOAD, paid only by a write that lands in a range.
///
///      `advance` makes one forward pass with a `Cursor`. Writes in ascending slot order walk the
///      ranges together, and once a write is past the last range every later ascending write costs
///      one comparison. Before walking, `advance` checks that the cursor's position is valid for
///      the slot, which holds exactly when no range before it reaches the slot. If it isn't, it
///      re-seats by binary search (`_lowerBound`) instead of reverting. That happens on a write
///      below the previous range, and also on a cursor carried over from another list, never
///      reset, or holding garbage. So neither the order of the writes nor the cursor's contents
///      can change the verdict, only the gas. Input sorted within each CALL/CREATE-bounded slice,
///      as gas-analyzer's canonical extraction emits it, pays at most one re-seat per slice.
///
///      Writes are judged against storage as it stands when the check runs, which is exact only
///      right before each write executes. That is how `_run` calls it. Comparison checkers, and a
///      pre-pass over a whole program with the extra rule a pre-pass needs, live in
///      `test/utils/StorageGuardVariants.sol`, where the tests check this library against them.
library StorageGuard {
    /// @notice One protected interval of storage slots.
    /// @param start First protected slot (inclusive).
    /// @param end Last protected slot (inclusive).
    /// @param mask Protected bits within each slot: `FULL` for every bit, anything narrower only
    ///        when `start == end`. A write is rejected when it would change a protected bit.
    struct ProtectedRange {
        uint256 start;
        uint256 end;
        bytes32 mask;
    }

    /// @notice Merge state carried across consecutive writes. Start from a zeroed one. Its contents
    ///         only steer the search: `advance` re-checks `next` on every write, so a stale or
    ///         foreign cursor costs gas but cannot let a write through.
    /// @param next Where the last write's search ended: a hint for the next write's search.
    struct Cursor {
        uint256 next;
    }

    bytes32 internal constant FULL = bytes32(type(uint256).max);

    /// @notice `StateTracker`'s transition counter slot, which gets its own rule: a write may move
    ///         the counter forward, by at most `MAX_COUNTER_ADVANCE`, but never back.
    /// @dev A tracked function that calls another `trackState` function, or is re-entered, bumps
    ///      the counter more than once natively, and gas-analyzer copies that value into the
    ///      program. Settlement has bumped it only once, so an unchanged-only rule would reject the
    ///      copy on every attempt. Moving back is what would let old signed transitions replay, and
    ///      stays rejected; the bound keeps the counter from ever wrapping round to an old index.
    ///      Must equal `StateTracker.STATE_TRACKER_STORAGE_LOCATION` (pinned by a test).
    bytes32 internal constant COUNTER_SLOT = 0xdebfdfd5a50ad117c10898d68b5ccf0893c6b40d4f443f902e2e7646601bdeaf;

    /// @notice Most a single write may move the transition counter forward.
    uint256 internal constant MAX_COUNTER_ADVANCE = type(uint32).max;

    /// @notice A write would change protected bits.
    /// @param index Position of the offending op in its program (or in the caller's own sequence).
    /// @param slot The protected slot it writes.
    error ProtectedSlotWrite(uint256 index, bytes32 slot);

    /// @notice The range list is unsorted, overlapping, empty-masked or masks more than one slot.
    error InvalidRanges();

    /// @notice Reverts with `InvalidRanges` unless `ranges` is a well-formed denylist.
    /// @dev Per range: `start <= end`, a nonzero mask, a partial mask only on a single slot, and a
    ///      start above the previous range's end. The first range has no predecessor, so it is
    ///      checked with `first` set rather than against a sentinel end.
    function validateRanges(ProtectedRange[] memory ranges) internal pure {
        bool bad;
        assembly ("memory-safe") {
            let it := add(ranges, 0x20)
            let last := add(it, shl(5, mload(ranges)))
            let prevEnd := 0
            for { let first := 1 } lt(it, last) { it := add(it, 0x20) } {
                let r := mload(it)
                let start := mload(r)
                let end := mload(add(r, 0x20))
                let mask := mload(add(r, 0x40))
                bad := or(bad, gt(start, end))
                bad := or(bad, iszero(mask))
                bad := or(bad, and(iszero(eq(mask, not(0))), iszero(eq(start, end))))
                bad := or(bad, and(iszero(first), iszero(gt(start, prevEnd))))
                prevEnd := end
                first := 0
            }
        }
        if (bad) revert InvalidRanges();
    }

    // `advance` and `_lowerBound` walk `ranges` in assembly. A `ProtectedRange[] memory` is a
    // length word followed by one pointer per element, and each element is three words: start,
    // end, mask. Every loop compares its index with the length before dereferencing it.

    /// @notice Checks one write against `ranges` and moves `c` past it. Reverts with
    ///         `ProtectedSlotWrite` if the write would change a protected bit.
    /// @dev `ranges` must have passed `validateRanges`; an unvalidated list can fail open.
    function advance(Cursor memory c, ProtectedRange[] memory ranges, uint256 index, bytes32 slot, bytes32 value)
        internal
        view
    {
        uint256 s = uint256(slot);
        uint256 i = c.next;
        // The forward walk from `i` is right only if no range before `i` reaches `s`. Ends ascend
        // strictly in a validated list, so that holds exactly when `i <= len` and (`i == 0` or
        // `ranges[i-1].end < s`). Otherwise re-seat. `i` is compared with `len` before
        // `ranges[i-1]` is read.
        bool reseat;
        assembly ("memory-safe") {
            let len := mload(ranges)
            reseat := gt(i, len)
            if and(iszero(reseat), gt(i, 0)) {
                reseat := iszero(lt(mload(add(mload(add(ranges, shl(5, i))), 0x20)), s))
            }
        }
        if (reseat) i = _lowerBound(ranges, s);
        uint256 hit;
        assembly ("memory-safe") {
            let len := mload(ranges)
            let base := add(ranges, 0x20)
            for {} lt(i, len) { i := add(i, 1) } {
                if iszero(lt(mload(add(mload(add(base, shl(5, i))), 0x20)), s)) { break }
            }
            mstore(c, i)
            if lt(i, len) {
                let r := mload(add(base, shl(5, i)))
                if iszero(gt(mload(r), s)) { hit := r }
            }
        }
        if (hit != 0) _reject(hit, index, slot, value);
    }

    /// @dev Index of the first range whose end is at or above `s`, or `ranges.length` when there
    ///      is none. The library's only binary search. `lo < hi <= length` keeps `mid` in bounds
    ///      and every sum below 2^256.
    function _lowerBound(ProtectedRange[] memory ranges, uint256 s) private pure returns (uint256 lo) {
        assembly ("memory-safe") {
            let base := add(ranges, 0x20)
            for { let hi := mload(ranges) } lt(lo, hi) {} {
                let mid := shr(1, add(lo, hi))
                switch lt(mload(add(mload(add(base, shl(5, mid))), 0x20)), s)
                case 1 { lo := add(mid, 1) }
                default { hi := mid }
            }
        }
    }

    /// @dev `range` points at a range covering `slot`. Reverts unless the write leaves every
    ///      protected bit as it is in storage or, for the transition counter, moves it forward by
    ///      at most `MAX_COUNTER_ADVANCE` (see `COUNTER_SLOT`).
    function _reject(uint256 range, uint256 index, bytes32 slot, bytes32 value) private view {
        bytes32 mask;
        bytes32 current;
        assembly ("memory-safe") {
            mask := mload(add(range, 0x40))
            current := sload(slot)
        }
        if (slot == COUNTER_SLOT) {
            // Checked separately: the difference alone would let a write wrap round to zero.
            unchecked {
                if (value >= current && uint256(value) - uint256(current) <= MAX_COUNTER_ADVANCE) return;
            }
            revert ProtectedSlotWrite(index, slot);
        }
        if ((current ^ value) & mask != 0) revert ProtectedSlotWrite(index, slot);
    }
}

// src/libraries/TransitionDigest.sol

/// @notice An EIP-7702 authorization tuple, as signed: `[chainId, address, nonce, yParity, r, s]`.
struct Authorization {
    uint256 chainId;
    address delegate;
    uint64 nonce;
    uint8 yParity;
    uint256 r;
    uint256 s;
}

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

// src/TransitionGuard.sol

/// @title TransitionGuard
/// @notice EIP-1153 transient-storage reentrancy guard that doubles as an
///         "in transition" latch external contracts can query.
/// @dev Two holes in the unguarded settlement path, one mechanism:
///
///      1. **Reentrancy.** `StateChangeHandlerLib`'s `CALL` update runs an arbitrary target
///         with the gas the trace gave it, often all that's left, *mid-transition*: after
///         `trackState` has already bumped the counter and before the transition's later
///         updates have executed. A re-entrant `verifyAndUpdate` carrying transition N+1's
///         valid quorum signature would pass the transition-index check and interleave
///         N+1's updates inside N.
///         `guardTransition` makes the re-entrant call revert instead.
///
///      2. **Midway state.** During a `CALL` update the called contract observes storage
///         that never existed per the signed semantics: the transition counter already
///         shows N+1 while only a prefix of transition N's updates have landed. The quorum
///         signed the *final* post-transition state, not this intermediate one. The same
///         transient flag is exposed as `inTransition()`, so integrators reading a Gas
///         Killer contract can fail closed (revert or fall back) while a transition is
///         being applied, for one warm TLOAD (~100 gas) paid by the reader.
///
///      Transient storage clears automatically at the end of the transaction, so the
///      guard costs ~3 transient ops (~300 gas) per guarded call and never leaves a
///      dirty storage slot behind. Requires an EVM with EIP-1153 (Cancun or later).
///
///      The slot holds the active nested-settlement root rather than a flag, so a call tree
///      that re-enters this contract (A → B → A) can apply its second frame here while every
///      other re-entry still reverts. Single-transition and batch settlement hold
///      `EXCLUSIVE_MARKER`, a value no root (a hash output) can take.
abstract contract TransitionGuard {
    /// @notice Precomputed transient-storage slot for the guard flag
    /// @dev Computed as `keccak256("gasKiller.transitionGuard") - 1`, mirroring
    ///      `StateTracker`'s slot-derivation convention.
    bytes32 internal constant TRANSITION_GUARD_SLOT =
        0x577f51c71236185614d2425ce0aefc41d4e67f3a91a20821f72674b76f8d3ec0;

    bytes32 internal constant EXCLUSIVE_MARKER = bytes32(uint256(1));

    /// @notice Thrown when a guarded function is re-entered while a transition is applying
    error ReentrantTransition();

    /// @notice Reverts on re-entry and holds the in-transition latch for the duration of
    ///         the function body (a batch entrypoint holds it across the whole batch).
    modifier guardTransition() {
        _enterExclusive(EXCLUSIVE_MARKER);
        _;
        _exitTransition(bytes32(0));
    }

    /// @notice True while a state transition (or batch of transitions) is being applied
    /// @dev External contracts that read Gas Killer state and can be called mid-transition
    ///      (directly or transitively via a `CALL` update) should check this and fail
    ///      closed — mid-transition storage is not a quorum-signed state.
    function inTransition() public view virtual returns (bool locked) {
        return _activeRoot() != bytes32(0);
    }

    function _activeRoot() internal view returns (bytes32 root) {
        assembly {
            root := tload(TRANSITION_GUARD_SLOT)
        }
    }

    /// @dev For entrypoints that start a transition: reverts if any transition is applying.
    function _enterExclusive(bytes32 root) internal {
        if (_activeRoot() != bytes32(0)) revert ReentrantTransition();
        _setActiveRoot(root);
    }

    /// @dev For a nested frame: allowed when idle, or when re-entered by a frame of the same
    ///      root. Returns the value to restore on exit, so an inner frame of a cycle leaves the
    ///      outer frame's latch in place.
    function _enterNested(bytes32 root) internal returns (bytes32 previous) {
        previous = _activeRoot();
        if (previous != bytes32(0) && previous != root) revert ReentrantTransition();
        _setActiveRoot(root);
    }

    function _exitTransition(bytes32 previous) internal {
        _setActiveRoot(previous);
    }

    function _setActiveRoot(bytes32 root) private {
        assembly {
            tstore(TRANSITION_GUARD_SLOT, root)
        }
    }
}

// lib/openzeppelin-contracts/contracts/utils/introspection/ERC165.sol

// OpenZeppelin Contracts v4.4.1 (utils/introspection/ERC165.sol)

/**
 * @dev Implementation of the {IERC165} interface.
 *
 * Contracts that want to implement ERC165 should inherit from this contract and override {supportsInterface} to check
 * for the additional interface id that will be supported. For example:
 *
 * ```solidity
 * function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
 *     return interfaceId == type(MyInterface).interfaceId || super.supportsInterface(interfaceId);
 * }
 * ```
 *
 * Alternatively, {ERC165Storage} provides an easier to use but more expensive implementation.
 */
abstract contract ERC165 is IERC165 {
    /**
     * @dev See {IERC165-supportsInterface}.
     */
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC165).interfaceId;
    }
}

// lib/openzeppelin-contracts/contracts/utils/introspection/ERC165Checker.sol

// OpenZeppelin Contracts (last updated v4.9.0) (utils/introspection/ERC165Checker.sol)

/**
 * @dev Library used to query support of an interface declared via {IERC165}.
 *
 * Note that these functions return the actual result of the query: they do not
 * `revert` if an interface is not supported. It is up to the caller to decide
 * what to do in these cases.
 */
library ERC165Checker {
    // As per the EIP-165 spec, no interface should ever match 0xffffffff
    bytes4 private constant _INTERFACE_ID_INVALID = 0xffffffff;

    /**
     * @dev Returns true if `account` supports the {IERC165} interface.
     */
    function supportsERC165(address account) internal view returns (bool) {
        // Any contract that implements ERC165 must explicitly indicate support of
        // InterfaceId_ERC165 and explicitly indicate non-support of InterfaceId_Invalid
        return
            supportsERC165InterfaceUnchecked(account, type(IERC165).interfaceId) &&
            !supportsERC165InterfaceUnchecked(account, _INTERFACE_ID_INVALID);
    }

    /**
     * @dev Returns true if `account` supports the interface defined by
     * `interfaceId`. Support for {IERC165} itself is queried automatically.
     *
     * See {IERC165-supportsInterface}.
     */
    function supportsInterface(address account, bytes4 interfaceId) internal view returns (bool) {
        // query support of both ERC165 as per the spec and support of _interfaceId
        return supportsERC165(account) && supportsERC165InterfaceUnchecked(account, interfaceId);
    }

    /**
     * @dev Returns a boolean array where each value corresponds to the
     * interfaces passed in and whether they're supported or not. This allows
     * you to batch check interfaces for a contract where your expectation
     * is that some interfaces may not be supported.
     *
     * See {IERC165-supportsInterface}.
     *
     * _Available since v3.4._
     */
    function getSupportedInterfaces(
        address account,
        bytes4[] memory interfaceIds
    ) internal view returns (bool[] memory) {
        // an array of booleans corresponding to interfaceIds and whether they're supported or not
        bool[] memory interfaceIdsSupported = new bool[](interfaceIds.length);

        // query support of ERC165 itself
        if (supportsERC165(account)) {
            // query support of each interface in interfaceIds
            for (uint256 i = 0; i < interfaceIds.length; i++) {
                interfaceIdsSupported[i] = supportsERC165InterfaceUnchecked(account, interfaceIds[i]);
            }
        }

        return interfaceIdsSupported;
    }

    /**
     * @dev Returns true if `account` supports all the interfaces defined in
     * `interfaceIds`. Support for {IERC165} itself is queried automatically.
     *
     * Batch-querying can lead to gas savings by skipping repeated checks for
     * {IERC165} support.
     *
     * See {IERC165-supportsInterface}.
     */
    function supportsAllInterfaces(address account, bytes4[] memory interfaceIds) internal view returns (bool) {
        // query support of ERC165 itself
        if (!supportsERC165(account)) {
            return false;
        }

        // query support of each interface in interfaceIds
        for (uint256 i = 0; i < interfaceIds.length; i++) {
            if (!supportsERC165InterfaceUnchecked(account, interfaceIds[i])) {
                return false;
            }
        }

        // all interfaces supported
        return true;
    }

    /**
     * @notice Query if a contract implements an interface, does not check ERC165 support
     * @param account The address of the contract to query for support of an interface
     * @param interfaceId The interface identifier, as specified in ERC-165
     * @return true if the contract at account indicates support of the interface with
     * identifier interfaceId, false otherwise
     * @dev Assumes that account contains a contract that supports ERC165, otherwise
     * the behavior of this method is undefined. This precondition can be checked
     * with {supportsERC165}.
     *
     * Some precompiled contracts will falsely indicate support for a given interface, so caution
     * should be exercised when using this function.
     *
     * Interface identification is specified in ERC-165.
     */
    function supportsERC165InterfaceUnchecked(address account, bytes4 interfaceId) internal view returns (bool) {
        // prepare call
        bytes memory encodedParams = abi.encodeWithSelector(IERC165.supportsInterface.selector, interfaceId);

        // perform static call
        bool success;
        uint256 returnSize;
        uint256 returnValue;
        assembly {
            success := staticcall(30000, account, add(encodedParams, 0x20), mload(encodedParams), 0x00, 0x20)
            returnSize := returndatasize()
            returnValue := mload(0x00)
        }

        return success && returnSize >= 0x20 && returnValue > 0;
    }
}

// src/interface/IGasKillerSDK.sol

/// @title IGasKillerSDK
/// @notice Interface for GasKillerSDK contracts
/// @dev Defines the core functionality that GasKillerSDK implementations must
///      provide. State updates are approved by an operator quorum expressed as a
///      **single** aggregate Schnorr signature verified by a `SchnorrStakeRegistry`
///      (constant gas, non-signer subtraction) instead of `N` per-operator ECDSA
///      signatures. Deliberately single-function so
///      `type(IGasKillerSDK).interfaceId` equals the `verifyAndUpdate`
///      selector — the router's ERC-165 preflight probes exactly this ID.
interface IGasKillerSDK is IERC165 {
    /// @notice Verify the operators' aggregate Schnorr quorum signature and apply the
    ///         encoded state updates
    /// @dev Payable, and `msg.value` is part of the signed digest: the transition settles only
    ///      with exactly the value the task was analyzed with, so a function that credits
    ///      `msg.value` cannot be settled without its ETH. Value moved by state updates is fixed
    ///      inside the signed `storageUpdates`; a shortfall reverts the whole transition.
    ///
    ///      The quorum signs `getMessageHash` (or `getMessageHashWithValue`) over these fields.
    ///      The caller doesn't pass the digest: the contract rebuilds it from the arguments and
    ///      `msg.value`, so a payload that differs in any signed field fails the signature check.
    ///
    ///      `payable` does not change the function selector, so
    ///      `type(IGasKillerSDK).interfaceId` — which the router's ERC-165 preflight
    ///      probes — is unaffected.
    /// @param referenceBlockNumber The block number at which operator keys and stake
    ///        weights are evaluated by the stake registry
    /// @param storageUpdates The storage updates to verify and apply
    /// @param transitionIndex The transition index
    /// @param targetFunction The target function selector
    /// @param inputsHash Commitment to the traced caller, anchor block, calldata, gas limits and
    ///        EIP-7702 authorizations
    ///        (`TransitionDigest.inputsHash`). Must not be zero (`MissingInputsHash`); otherwise
    ///        opaque on-chain. It lets a wrong transition be re-executed and attributed to its
    ///        signers (`GasKillerSlasher`).
    /// @param s Aggregate Schnorr response scalar
    /// @param Raddr Aggregate nonce address `address(R)`
    /// @param nonSigners Operators that did not sign, in strictly ascending order
    function verifyAndUpdate(
        uint32 referenceBlockNumber,
        bytes calldata storageUpdates,
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        uint256 s,
        address Raddr,
        address[] calldata nonSigners
    ) external payable;
}

// src/interface/ISchnorrApprovalRegistry.sol

/// @notice An aggregate Schnorr quorum signature and the reference block it is checked at.
struct QuorumSignature {
    uint256 s;
    address Raddr;
    address[] nonSigners;
    uint256 refBlock;
}

/// @title ISchnorrApprovalRegistry
/// @notice Per-transaction root approvals for nested settlement. The root of a nested tree
///         is verified once, and every frame of the tree checks the cached approval in its own
///         registry instead of re-verifying the signature.
/// @dev Kept separate from `ISchnorrStakeRegistry` so consumers that never nest, and the
///      mocks they are tested against, see no new surface. Implementations must report this
///      interface through ERC-165: a consumer reports `IGasKillerNested` only when its registry
///      does.
interface ISchnorrApprovalRegistry is ISchnorrStakeRegistry {
    error ApprovalExpired(uint256 expiryBlock);
    error InvalidExpiryProof();
    error InvalidApprovalSignature();

    /// @notice Verify a quorum signature over `root` and approve it for the rest of this
    ///         transaction.
    /// @dev Reverts unless the signature verifies exactly as `isValidSignature` would, the
    ///      expiry leaf for `(rootContract, expiryBlock)` is in the tree, and the expiry has not
    ///      passed. A repeat call re-runs every check but keeps the first approved `refBlock`.
    /// @param root         the signed Merkle root.
    /// @param rootContract the contract whose tree entrypoint settles the root.
    /// @param expiryBlock  the last block at which the tree may settle.
    /// @param expiryProof  Merkle proof of the expiry leaf.
    /// @param sig          the quorum signature over `root`.
    function verifyAndApprove(
        bytes32 root,
        address rootContract,
        uint256 expiryBlock,
        bytes32[] calldata expiryProof,
        QuorumSignature calldata sig
    ) external;

    /// @notice Whether `root` was approved earlier in this transaction, and at which reference
    ///         block.
    /// @dev Reports unapproved once an operator-set change has moved `effectiveBlock` past the
    ///      approved `refBlock`, so a mid-transaction mutation fails closed.
    function approvedRefBlock(bytes32 root) external view returns (bool approved, uint256 refBlock);
}

// src/interface/IGasKillerNested.sol

/// @notice Everything the root contract needs to settle a nested tree.
/// @param root            the signed Merkle root.
/// @param expiryBlock     the last block at which the tree may settle.
/// @param expiryProof     Merkle proof of the expiry leaf.
/// @param sig             the quorum signature over `root`.
/// @param transitionIndex expected `stateTransitionCount() - 1` of the root contract.
/// @param targetFunction  selector bound into the root leaf.
/// @param inputsHash      commitment to the root call's traced inputs, bound into the root leaf
///                        (`TransitionDigest.inputsHash`).
/// @param storageUpdates  the root frame's program.
/// @param proof           Merkle proof of the root leaf.
/// @param children        one `abi.encode(NestedFrames.Witness)` per `NESTED` op in the root
///                        frame's program, in program order.
struct TreeSubmission {
    bytes32 root;
    uint256 expiryBlock;
    bytes32[] expiryProof;
    QuorumSignature sig;
    uint256 transitionIndex;
    bytes4 targetFunction;
    bytes32 inputsHash;
    bytes storageUpdates;
    bytes32[] proof;
    bytes[] children;
}

/// @title IGasKillerNested
/// @notice Nested settlement: one quorum signature over a Merkle root authorizes a tree of
///         frames across SDK-enabled contracts, each applied by the contract it belongs to.
/// @dev An ERC-165 extension separate from `IGasKillerSDK`, whose interface ID must stay equal
///      to the `verifyAndUpdate` selector the router probes.
interface IGasKillerNested {
    error NotApproved(bytes32 root);
    error LeafMismatch(bytes32 expected, bytes32 computed);
    error NotPendingChild(address parent, bytes32 leaf);
    error NotTreeMember(bytes32 leaf);

    /// @notice Settle a tree whose root frame belongs to this contract.
    function verifyAndUpdateTree(TreeSubmission calldata submission) external payable;

    /// @notice Apply this contract's frame of an approved tree. Called by the frame's signed
    ///         parent while it executes the `NESTED` op that names this frame.
    /// @param root         the approved root.
    /// @param expectedLeaf the leaf hash the parent's signed program names.
    /// @param witness      `abi.encode(NestedFrames.Witness)` for this frame.
    /// @return             `applyNested.selector`; the parent rejects any other return.
    function applyNested(bytes32 root, bytes32 expectedLeaf, bytes calldata witness) external payable returns (bytes4);

    /// @notice The leaf of the child this contract is calling right now, or zero.
    function pendingChild() external view returns (bytes32);
}

// src/libraries/NestedFrames.sol

/// @title NestedFrames
/// @notice Leaf hashing, tree membership and witness decoding for nested settlement, where
///         one quorum signature over a Merkle root authorizes every frame of a call tree.
/// @dev A tree's leaves are an expiry leaf followed by one leaf per frame in execution order.
///      Internal nodes use OpenZeppelin's sorted-pair keccak. Every leaf is a sha256 digest
///      computed here from typed fields, so callers never hand in a leaf hash and an internal
///      node can never be presented as a leaf.
///
///      Three leaf types:
///        - root leaf:   the single-transition digest, value included, so a consumer settled
///                       without nesting signs exactly what it signs for `verifyAndUpdate`;
///        - nested leaf: a callee frame, binding chain, contract, caller, value and index;
///        - expiry leaf: the block after which neither the root nor any frame may settle.
///      The nested and expiry tags are keccak-derived words in the first slot of their
///      preimages, where the root leaf carries a transition index, so no preimage of one type
///      can equal a preimage of another.
library NestedFrames {
    /// keccak256("gaskiller.nested.leaf.v1")
    bytes32 internal constant NESTED_LEAF_TAG = 0x292ca629b989c44a85e556e7c24acc26f9ab093b2b23c689f951e91718228c18;
    /// keccak256("gaskiller.nested.expiry.v1")
    bytes32 internal constant EXPIRY_LEAF_TAG = 0xc5763e3656f5ee85e7416218ca476fe6364ba9f67d13b29c7331d1d1131dd88a;

    /// @notice The only frame mode this build accepts: transition-counter pinning.
    /// @dev Compiled in, never read from a witness, so a contract built before a new mode
    ///      cannot be made to accept leaves signed for it.
    uint8 internal constant MODE = 0;

    /// @notice The unsigned data a parent passes to a child alongside the child's leaf hash.
    /// @dev `children` are opaque `abi.encode(Witness)` blobs because the ABI cannot express a
    ///      recursive struct. Everything here is authenticated through the leaf and the proof;
    ///      `calldataHash` is recorded for fraud proofs and re-derived by nothing on-chain.
    struct Witness {
        bytes32 calldataHash;
        bytes storageUpdates;
        bytes32[] proof;
        bytes[] children;
    }

    /// @dev The single-transition digest of `GasKillerSDK`, through the shared `TransitionDigest`.
    function rootLeaf(
        uint256 transitionIndex,
        address target,
        bytes4 targetFunction,
        bytes32 inputsHash,
        bytes memory storageUpdates,
        uint256 value
    ) internal view returns (bytes32) {
        return TransitionDigest.digest(
            transitionIndex, block.chainid, target, targetFunction, inputsHash, storageUpdates, value
        );
    }

    function nestedLeaf(
        address target,
        uint256 transitionIndex,
        address caller,
        uint256 value,
        bytes32 calldataHash,
        bytes memory storageUpdates
    ) internal view returns (bytes32) {
        return sha256(
            abi.encode(
                NESTED_LEAF_TAG,
                block.chainid,
                target,
                transitionIndex,
                caller,
                value,
                calldataHash,
                MODE,
                storageUpdates
            )
        );
    }

    function expiryLeaf(address rootContract, uint256 expiryBlock) internal view returns (bytes32) {
        return sha256(abi.encode(EXPIRY_LEAF_TAG, block.chainid, rootContract, expiryBlock));
    }

    function isMember(bytes32[] memory proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        return MerkleProof.verify(proof, root, leaf);
    }

    function isMemberCalldata(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        return MerkleProof.verifyCalldata(proof, root, leaf);
    }

    /// @dev `abi.decode` bounds-checks every offset and length, so a malformed witness reverts
    ///      rather than decoding garbage.
    function decodeWitness(bytes memory encoded) internal pure returns (Witness memory) {
        return abi.decode(encoded, (Witness));
    }
}

// src/StateChangeHandlerLib.sol

/// @notice Discriminator enum for the type of state update operation to execute
/// @dev Two groups, kept contiguous:
///      - EVM ops (0-8), each the replay of one opcode the consumer executed in the trace:
///        `SSTORE`, `CALL`, `LOG0`-`LOG4`, `CREATE`, `CREATE2`. `CALL` and `CREATE` carry an
///        optional pin of their result.
///      - SDK ops (9 and up), which have no single opcode behind them: `NESTED` hands a callee
///        its own signed frame, and the `*_CHECK` ops re-check a read the trace made.
///      New SDK ops go at the end.
enum StateUpdateType {
    // ---- EVM ops: replay an opcode
    /// @notice Write a 32-byte value directly to a storage slot (`SSTORE`)
    STORE,
    /// @notice Execute an external call with optional ETH value transfer
    CALL,
    /// @notice Emit a log with no indexed topics
    LOG0,
    /// @notice Emit a log with one indexed topic
    LOG1,
    /// @notice Emit a log with two indexed topics
    LOG2,
    /// @notice Emit a log with three indexed topics
    LOG3,
    /// @notice Emit a log with four indexed topics
    LOG4,
    /// @notice Deploy a contract using CREATE (nonce-derived address)
    CREATE,
    /// @notice Deploy a contract using CREATE2 (salt-derived deterministic address)
    CREATE2,
    // ---- SDK ops: no single opcode behind them
    /// @notice Apply an SDK-enabled callee's own signed frame of a nested tree
    NESTED,
    /// @notice Re-run a read-only call and check its result against the trace
    STATICCALL_CHECK,
    /// @notice Check an account's ETH balance against the trace
    BALANCE_CHECK,
    /// @notice Check an account's code hash against the trace
    CODEHASH_CHECK
}

/// @notice The tree a program runs inside, when it runs inside one.
/// @dev `root` is zero for single-transition settlement, where `NESTED` ops are rejected.
///      `children` holds one witness per `NESTED` op in program order; `consumed` counts the
///      ones handed out so far.
struct NestedContext {
    bytes32 root;
    bytes[] children;
    uint256 consumed;
}

/// @notice What a program may send out of its contract. Checked before every op that runs other
///         code with the contract's authority or moves its ETH: `CALL`, `CREATE`, `CREATE2` and
///         `NESTED`. Not before the read checks (`STATICCALL_CHECK` and the like): they can run
///         code at any address, as the consumer, but can't change state.
/// @dev `StorageGuard` only sees `STORE`s. A signed `CALL` runs real code as the consumer, so a
///      malicious quorum could otherwise spend anything the consumer holds or controls elsewhere.
///      Before each such op, `_run` adds its value to `sent`, reverts with
///      `OutgoingValueExceeded` once the total passes `valueCap`, and then calls `authorize`,
///      which reverts to reject the op. Before all that, a `CALL` to the running contract
///      itself reverts with `SelfCall` unless `allowSelfCall` allows its selector.
/// @param valueCap The most wei the program's ops may send in total. Value an op sends to the
///        running contract itself (an allowed self-call) stays in it and doesn't count.
/// @param sent Wei sent so far by the program's ops. Start it at zero.
/// @param authorize Called as `(index, kind, target, value, data)`. For a
///        `CALL`, `data` is the calldata. For `CREATE`/`CREATE2` it is the initcode, with a zero
///        `target`, since the address isn't known before the deployment. For `NESTED`, `data` is
///        empty: the callee applies and checks its own signed frame.
/// @param allowSelfCall Called with the selector of a `CALL` to the running contract; returns
///        whether to let it run. `selector` is zero only for empty calldata;
///        malformed calldata (1 to 3 bytes, or a zero selector with a payload) is rejected
///        without asking. Checked here rather than left to `authorize`, so an `authorize` that is
///        overridden can't drop it, and so a `CALL` elsewhere only pays one comparison. Inside a
///        `GasKillerSDK` contract, build the policy with its `_callPolicy`. A policy built by
///        hand should pass `StateChangeHandlerLib._rejectSelfCalls` unless it means to allow
///        self-calls; `_unrestrictedCalls()` allows them all.
///      The policy isn't told which tracked function the program is for: the quorum names that
///      function and nothing checks it against the program, so no rule may depend on it.
struct CallPolicy {
    uint256 valueCap;
    uint256 sent;
    function(uint256, StateUpdateType, address, uint256, bytes memory) authorize;
    function(bytes4) view returns (bool) allowSelfCall;
}

/// @title StateChangeHandlerLib
/// @notice Library for decoding and executing batched state update operations
/// @dev Processes ABI-encoded arrays of typed state updates; supports STORE, CALL, LOG0-LOG4,
///      CREATE, CREATE2, NESTED and the observation checks.
///
///      The consumer's writes were computed against external state as of the trace, and its
///      `CALL`s run against external state as of settlement. To keep the two from drifting
///      apart silently (a swap that returns less than the trace credited), a program pins what
///      its contract observed from outside: a `CALL`'s result hash, a `CREATE`'s address,
///      and the `*_CHECK` ops for reads that changed no state (`STATICCALL`, `BALANCE`,
///      `SELFBALANCE`, `EXTCODEHASH`, `EXTCODESIZE`), each at its position in the trace. A
///      mismatch reverts with `ObservationMismatch`. Block values (`block.timestamp` and the
///      like) can't be pinned, as settlement lands in a later block: a transition is defined as
///      of its reference block, and the program carries the values it saw there.
///
///      A result hash is `keccak256(abi.encodePacked(success, returndata))`. Pinning a `CALL` or
///      `CREATE` is optional: with a zero hash a `CALL` must still succeed, but its return data
///      isn't checked, and a zero address leaves a deployment's address unchecked. A pinned
///      `CALL` that sends no value may revert if the trace saw it revert with data (a caught
///      revert): its hash then covers the failure, and the program goes on. Its policy hooks ran before it,
///      so they charge it as if it had gone through (a deposit `transferFrom` that now fails is
///      charged as tokens out): never less than it moved. A caught revert whose result depended
///      on a gas cap (an out-of-gas from `f{gas: n}()`) can't be pinned: settlement replays the
///      cap, but an out-of-gas returns no data, and the callee's gas use differs from the trace
///      (other slots are warm), so the analyzer has to reject the task. The read checks run code
///      at any address without the call policy (the allow list doesn't cover them); they can't
///      change state.
library StateChangeHandlerLib {
    /// @dev keccak256("gasKiller.unattributedValue") - 1. The part of the contract's balance the
    ///      running program's trace didn't see: in a batch, the value later items brought, and
    ///      any surplus. A `BALANCE_CHECK` of the contract itself subtracts it.
    bytes32 internal constant UNATTRIBUTED_VALUE_SLOT =
        0xf604dfbedb1e391be66692991e94988183c331594e7cf996e89aff22b10f3d1b;

    /// @dev Sets the value `BALANCE_CHECK` subtracts from this contract's own balance. Zero
    ///      outside a batch.
    function _setUnattributedValue(uint256 value) internal {
        assembly {
            tstore(UNATTRIBUTED_VALUE_SLOT, value)
        }
    }

    /// keccak256("gasKiller.pendingChild") - 1, following `StateTracker`'s slot convention.
    bytes32 internal constant PENDING_CHILD_SLOT = 0x70b036af5917f7c22df33faec4b5fd311a27d9e8310987dea3cc060d66152963;

    function _pendingChild() internal view returns (bytes32 leaf) {
        assembly {
            leaf := tload(PENDING_CHILD_SLOT)
        }
    }

    function _setPendingChild(bytes32 leaf) private {
        assembly {
            tstore(PENDING_CHILD_SLOT, leaf)
        }
    }

    /// @dev Runs a program outside any tree, rejecting every NESTED op. Dispatching NESTED
    ///      through a function pointer keeps `_runNested` out of consumers that never nest.
    ///      Every STORE is checked against `ranges` (see `_run`). The list is validated first
    ///      (`StorageGuard.InvalidRanges`), so a malformed one reverts rather than failing open,
    ///      and an empty one reverts with `NoProtectedRanges` rather than running unchecked; the
    ///      only unchecked path is the explicitly named `_runStateUpdatesUnguarded`. Validating
    ///      costs O(k) per program; a caller whose list is already validated, as `GasKillerSDK`'s
    ///      is at deployment, can use `_runStateUpdatesPrevalidated` instead. Every CALL, CREATE,
    ///      CREATE2 and NESTED is checked against `policy` (see `CallPolicy`); pass
    ///      `_unrestrictedCalls()` for none.
    function _runStateUpdates(
        StateUpdateType[] memory types,
        bytes[] memory args,
        StorageGuard.ProtectedRange[] memory ranges,
        CallPolicy memory policy
    ) internal {
        StorageGuard.validateRanges(ranges);
        _runStateUpdatesPrevalidated(types, args, ranges, policy);
    }

    /// @dev Runs a program inside the tree in `ctx`, checking every STORE against `ranges`. As
    ///      above, `ranges` is validated first and may not be empty.
    function _runStateUpdates(
        StateUpdateType[] memory types,
        bytes[] memory args,
        StorageGuard.ProtectedRange[] memory ranges,
        CallPolicy memory policy,
        NestedContext memory ctx
    ) internal {
        StorageGuard.validateRanges(ranges);
        _runStateUpdatesPrevalidated(types, args, ranges, policy, ctx);
    }

    /// @dev `_runStateUpdates` without validating `ranges`. **`ranges` must already have passed
    ///      `StorageGuard.validateRanges`**: a malformed list fails open, silently letting writes
    ///      to protected slots through. `GasKillerSDK` uses it with `_settlementRanges()`, one of two
    ///      constants of the contract's code (with and without the proxy slots), both validated
    ///      by its constructor. An empty list
    ///      still reverts with `NoProtectedRanges`.
    function _runStateUpdatesPrevalidated(
        StateUpdateType[] memory types,
        bytes[] memory args,
        StorageGuard.ProtectedRange[] memory ranges,
        CallPolicy memory policy
    ) internal {
        require(ranges.length != 0, NoProtectedRanges());
        NestedContext memory none;
        _run(types, args, ranges, StorageGuard.advance, policy, none, _rejectNested);
    }

    /// @dev `_runStateUpdates` inside the tree in `ctx`, without validating `ranges`. Same
    ///      precondition as above.
    function _runStateUpdatesPrevalidated(
        StateUpdateType[] memory types,
        bytes[] memory args,
        StorageGuard.ProtectedRange[] memory ranges,
        CallPolicy memory policy,
        NestedContext memory ctx
    ) internal {
        require(ranges.length != 0, NoProtectedRanges());
        _run(types, args, ranges, StorageGuard.advance, policy, ctx, _runNested);
    }

    /// @dev Runs a program outside any tree **without checking any STORE**: a signed program can
    ///      overwrite any slot, including the transition counter, the SDK's configuration and an
    ///      owner. Only for a consumer that has opted out with
    ///      `GasKillerSDK._unsafeDisableStorageGuard`. A separate, explicitly named entry point:
    ///      the guarded ones reject an empty list, so no list a caller builds can turn protection
    ///      off.
    ///      `policy` still applies: the opt-out covers STOREs only.
    function _runStateUpdatesUnguarded(StateUpdateType[] memory types, bytes[] memory args, CallPolicy memory policy)
        internal
    {
        NestedContext memory none;
        StorageGuard.ProtectedRange[] memory noRanges;
        _run(types, args, noRanges, _skipCheck, policy, none, _rejectNested);
    }

    /// @dev Runs a program inside the tree in `ctx` without checking any STORE. As above, only
    ///      for a consumer that has opted out.
    function _runStateUpdatesUnguarded(
        StateUpdateType[] memory types,
        bytes[] memory args,
        CallPolicy memory policy,
        NestedContext memory ctx
    ) internal {
        StorageGuard.ProtectedRange[] memory noRanges;
        _run(types, args, noRanges, _skipCheck, policy, ctx, _runNested);
    }

    /// @dev A policy that allows every op, self-calls included, and any total value, for callers
    ///      outside a `GasKillerSDK` contract.
    function _unrestrictedCalls() internal pure returns (CallPolicy memory) {
        return CallPolicy(type(uint256).max, 0, _allowCall, _allowAllSelfCalls);
    }

    function _allowCall(uint256, StateUpdateType, address, uint256, bytes memory) private pure {}

    function _allowAllSelfCalls(bytes4) private pure returns (bool) {
        return true;
    }

    /// @dev An `allowSelfCall` that rejects every self-call: the safe choice for a `CallPolicy`
    ///      built by hand.
    function _rejectSelfCalls(bytes4) internal pure returns (bool) {
        return false;
    }

    /// @dev Counts `value` against the policy's cap, unless the op sends it to the running
    ///      contract itself, then hands the op to its `authorize`.
    function _authorize(
        CallPolicy memory policy,
        uint256 index,
        StateUpdateType kind,
        address target,
        uint256 value,
        bytes memory data
    ) private {
        if (value != 0) _countValue(policy, index, target, value);
        policy.authorize(index, kind, target, value, data);
    }

    /// @dev Adds `value` to the policy's total, or reverts once it passes the cap. Value sent to
    ///      the running contract itself stays in it and isn't counted. Out of line, like
    ///      `_checkSelfCall`, so a zero-value op pays only the `value` check.
    function _countValue(CallPolicy memory policy, uint256 index, address target, uint256 value) private view {
        if (target == address(this)) return;
        uint256 sent = policy.sent;
        uint256 cap = policy.valueCap;
        // Compared against the headroom, not as `sent + value > cap`: with a cap near
        // `type(uint256).max` the sum could overflow into a panic instead of this error.
        // `sent > cap` is checked first, since a hand-built policy may not start `sent` at zero
        // and the subtraction would then wrap. The reported total saturates rather than wrapping,
        // and once both checks pass `sent + value <= cap`.
        unchecked {
            if (sent > cap || value > cap - sent) {
                uint256 total = sent + value;
                revert OutgoingValueExceeded(index, total < sent ? type(uint256).max : total, cap);
            }
            policy.sent = sent + value;
        }
    }

    /// @dev Rejects a `CALL` to the running contract unless the policy's `allowSelfCall` allows
    ///      its selector. Kept out of line so a `CALL` elsewhere pays only the address check.
    ///      Selector zero stands only for empty calldata (a plain ETH transfer). Calldata of 1 to 3
    ///      bytes, or of 4 or more starting with `0x00000000`, is rejected without asking
    ///      `allowSelfCall`: Solidity routes it to the fallback with a payload, so allowing the
    ///      ETH-transfer case, or a selector its zero-padding matches, must not let it through.
    function _checkSelfCall(CallPolicy memory policy, uint256 index, bytes memory data) private view {
        uint256 length = data.length;
        bytes4 selector;
        if (length >= 4) {
            // One `mload` rather than `bytes4(data)`, which costs about 240 gas more, as in
            // `CallAllowList.check`.
            assembly ("memory-safe") {
                selector := and(mload(add(data, 0x20)), shl(224, 0xffffffff))
            }
            require(selector != bytes4(0), SelfCall(index, selector));
        } else if (length != 0) {
            revert SelfCall(index, bytes4(data)); // zero-padded
        }
        require(policy.allowSelfCall(selector), SelfCall(index, selector));
    }

    /// @dev The STORE check of an unguarded run: none.
    function _skipCheck(StorageGuard.Cursor memory, StorageGuard.ProtectedRange[] memory, uint256, bytes32, bytes32)
        private
        pure {}

    /// @notice Decodes and executes a series of state updates
    /// @dev This function processes an array of state updates, executing them in sequence. Each update can be one of:
    ///      - STORE: Direct storage writes using assembly
    ///      - CALL: External contract calls with value transfer
    ///      - LOG0-LOG4: Event emission with 0-4 indexed topics
    ///      - CREATE: Contract deployment via CREATE opcode
    ///      - CREATE2: Deterministic contract deployment via CREATE2 opcode
    ///      - NESTED: Hand a callee its own signed frame of the tree in `ctx`
    ///      - STATICCALL_CHECK, BALANCE_CHECK, CODEHASH_CHECK: check a read against the trace
    ///      A CALL can pin its result and a CREATE its address (see the library's notes).
    /// @param types Array of StateUpdateType enums indicating the type of each state update operation
    /// @param args Array of ABI-encoded arguments corresponding to each operation type
    /// @param ranges Protected storage. Nonempty when `check` is `StorageGuard.advance`: the
    ///        guarded entry points reject an empty list (`NoProtectedRanges`), so a caller can't
    ///        turn protection off by passing one. Empty from `_runStateUpdatesUnguarded`, whose
    ///        `_skipCheck` never reads it. When checked, it has passed
    ///        `StorageGuard.validateRanges`: in `_runStateUpdates`, or before the caller of
    ///        `_runStateUpdatesPrevalidated` (`GasKillerSDK`'s constructor). Every
    ///        STORE is checked right before it executes and reverts with
    ///        `StorageGuard.ProtectedSlotWrite` if it would change a protected bit. Checking at
    ///        that moment is exact even after a CALL has legitimately changed protected storage.
    /// @param check The STORE check: `StorageGuard.advance`, or `_skipCheck` (which ignores
    ///        `ranges`) from `_runStateUpdatesUnguarded`. A function pointer rather than a flag,
    ///        so neither path pays a per-write branch for the other.
    /// @param policy Checked before every CALL, CREATE, CREATE2 and NESTED, before it runs (see
    ///        `CallPolicy`). `policy.sent` accumulates across the program.
    /// @param ctx The tree this program runs inside; a zero root rejects every NESTED op
    /// @param nested The NESTED handler: `_runNested` inside a tree, `_rejectNested` outside one
    /// @dev types and args arrays must be equal length, with args[i] containing the encoded parameters for types[i]
    function _run(
        StateUpdateType[] memory types,
        bytes[] memory args,
        StorageGuard.ProtectedRange[] memory ranges,
        function(StorageGuard.Cursor memory, StorageGuard.ProtectedRange[] memory, uint256, bytes32, bytes32)
            view check,
        CallPolicy memory policy,
        NestedContext memory ctx,
        function(uint256, bytes memory, NestedContext memory, CallPolicy memory) nested
    ) private {
        require(types.length == args.length, InvalidArguments());
        StorageGuard.Cursor memory cursor;
        // `types.length` is re-read rather than held in a local: with `policy` the STORE branch
        // would otherwise be one slot past the stack limit.
        for (uint256 i = 0; i < types.length; ++i) {
            StateUpdateType stateUpdateType = types[i];
            bytes memory arg = args[i];

            if (stateUpdateType == StateUpdateType.STORE) {
                (bytes32 slot, bytes32 value) = abi.decode(arg, (bytes32, bytes32));
                check(cursor, ranges, i, slot, value);
                assembly {
                    sstore(slot, value)
                }
            } else if (stateUpdateType == StateUpdateType.CALL) {
                _call(policy, i, arg);
            } else if (stateUpdateType == StateUpdateType.LOG0) {
                // `_validateLogArg` checks that `arg` is a canonical, in-bounds encoding before this reads
                // directly out of its buffer. The `data` length word sits at `base + canonicalOffset`, and
                // any topics sit inline in the head at `base + 0x20*k`.
                _validateLogArg(arg, 0x20);
                assembly {
                    let dataPtr := add(add(arg, 0x20), 0x20)
                    log0(add(dataPtr, 0x20), mload(dataPtr))
                }
            } else if (stateUpdateType == StateUpdateType.LOG1) {
                _validateLogArg(arg, 0x40);
                assembly {
                    let base := add(arg, 0x20)
                    let dataPtr := add(base, 0x40)
                    log1(add(dataPtr, 0x20), mload(dataPtr), mload(add(base, 0x20)))
                }
            } else if (stateUpdateType == StateUpdateType.LOG2) {
                _validateLogArg(arg, 0x60);
                assembly {
                    let base := add(arg, 0x20)
                    let dataPtr := add(base, 0x60)
                    log2(add(dataPtr, 0x20), mload(dataPtr), mload(add(base, 0x20)), mload(add(base, 0x40)))
                }
            } else if (stateUpdateType == StateUpdateType.LOG3) {
                _validateLogArg(arg, 0x80);
                assembly {
                    let base := add(arg, 0x20)
                    let dataPtr := add(base, 0x80)
                    log3(
                        add(dataPtr, 0x20),
                        mload(dataPtr),
                        mload(add(base, 0x20)),
                        mload(add(base, 0x40)),
                        mload(add(base, 0x60))
                    )
                }
            } else if (stateUpdateType == StateUpdateType.LOG4) {
                _validateLogArg(arg, 0xa0);
                assembly {
                    let base := add(arg, 0x20)
                    let dataPtr := add(base, 0xa0)
                    log4(
                        add(dataPtr, 0x20),
                        mload(dataPtr),
                        mload(add(base, 0x20)),
                        mload(add(base, 0x40)),
                        mload(add(base, 0x60)),
                        mload(add(base, 0x80))
                    )
                }
            } else if (stateUpdateType == StateUpdateType.CREATE) {
                _create(policy, i, arg);
            } else if (stateUpdateType == StateUpdateType.CREATE2) {
                (bytes32 salt, uint256 value, bytes memory initcode) = abi.decode(arg, (bytes32, uint256, bytes));
                _authorize(policy, i, StateUpdateType.CREATE2, address(0), value, initcode);
                address deployed;
                assembly {
                    deployed := create2(value, add(initcode, 0x20), mload(initcode), salt)
                }
                require(deployed != address(0), DeploymentFailed());
            } else if (stateUpdateType == StateUpdateType.NESTED) {
                nested(i, arg, ctx, policy);
            } else {
                _check(stateUpdateType, i, arg);
            }
        }
        if (ctx.consumed != ctx.children.length) revert UnconsumedWitnesses(ctx.children.length, ctx.consumed);
    }

    /// @dev A `CALL`: `(target, value, callargs, resultHash, gasLimit)`.
    ///      `gasLimit` is the gas the callee gets, and never more than the traced `CALL` passed:
    ///      forwarding all gas instead would let a callee that only had the stipend in the trace
    ///      run real code mid-transition, such as re-entering the consumer's other functions
    ///      while the program is half applied. The EVM adds the 2,300 stipend when value is
    ///      sent, so a `transfer` or `send` (operand 0 with value, 2,300 without) gets the
    ///      stipend here too. A larger cap is the gas the callee needs at settlement (see
    ///      below), or the traced operand itself.
    ///      Settlement reverts with `InsufficientCallGas` unless the callee can get all of
    ///      `gasLimit`, so whoever submits the settlement can't starve the callee into another
    ///      path (an inner call that runs out of gas and is caught) while the call still
    ///      succeeds. A cap more than a settlement can supply, such as one recorded in a trace
    ///      run past the block gas limit, therefore makes the program unsettleable. The analyzer
    ///      clamps it.
    ///      `type(uint256).max` forwards everything left, unchecked, as before. The settler then
    ///      decides how much gas the callee gets: the fallback for a callee whose needed gas
    ///      wasn't worked out.
    ///      The cap has to cover settlement, not just the trace. An account or slot the trace had
    ///      warm is cold here unless an EIP-2930 access list warms it, and the settler picks the
    ///      access list. A callee short of gas doesn't always revert: one that catches an inner
    ///      out-of-gas succeeds down another path, and no pin need notice. So the analyzer sizes
    ///      `gasLimit` with nothing warm but what the program touched before this op, checks the
    ///      callee also reproduces with everything it touches warm, and rejects the task
    ///      otherwise. An access list then only makes the call cheaper.
    ///      Gas spent here also starves later items of a batch (e.g.
    ///      GasKillerSDK.verifyAndUpdateBatch): a greedy or griefing target can make the whole
    ///      atomic batch revert. No partial-state hazard, but it nullifies the batch's cost
    ///      amortization. See IGasKillerSDKBatch for the batch-assembly side.
    ///      A nonzero `resultHash` pins the result: a call that succeeds with other return data,
    ///      or fails when the trace saw it succeed, reverts. A pinned failure lets the program go
    ///      on, unless the call sends value: a failure with empty data can also be the EVM's own
    ///      (a value shortfall, call depth), which the trace didn't see, so such a call must
    ///      succeed.
    function _call(CallPolicy memory policy, uint256 i, bytes memory arg) private {
        // Earlier layouts, `(target, value, callargs)` and `(target, value, callargs,
        // resultHash)`, would decode with other words in place of the hash and the gas limit:
        // reject anything but the canonical offset.
        _requireOffset(arg, 0x40, 0xa0, i);
        (address target, uint256 value, bytes memory callargs, bytes32 expected, uint256 gasLimit) =
            abi.decode(arg, (address, uint256, bytes, bytes32, uint256));
        if (target == address(this)) _checkSelfCall(policy, i, callargs);
        _authorize(policy, i, StateUpdateType.CALL, target, value, callargs);
        if (gasLimit != type(uint256).max) _requireCallGas(i, gasLimit);
        bool success;
        assembly {
            success := call(gasLimit, target, value, add(callargs, 0x20), mload(callargs), 0, 0)
        }
        if (expected != bytes32(0) && (success || _pinnableFailure(value))) {
            bytes32 actual = _resultHash(success);
            if (actual == expected) return;
            // A failure is reported with its revert data, which says more than a hash.
            if (success) revert ObservationMismatch(i, expected, actual);
        }
        if (!success) revert RevertingContext(i, target, _returnData(), callargs);
    }

    /// @dev The most a `CALL` itself can cost before its callee starts: a cold account (2,600),
    ///      a value transfer (9,000) and a new account (25,000), plus the few operations between
    ///      the check and the `CALL`. Generous on purpose: overestimating only asks the settler
    ///      for a little more gas, which is refunded.
    uint256 private constant _CALL_OVERHEAD = 40_000;

    /// @dev Reverts unless the next `CALL` can give its callee all of `gasLimit`: the EVM passes
    ///      at most 63/64 of the gas left after the `CALL`'s own cost.
    function _requireCallGas(uint256 i, uint256 gasLimit) private view {
        uint256 left = gasleft();
        uint256 available = left > _CALL_OVERHEAD ? left - _CALL_OVERHEAD : 0;
        require(available - available / 64 >= gasLimit, InsufficientCallGas(i, gasLimit));
    }

    /// @dev A `CREATE`: `(value, initcode, expected)`. A nonzero `expected` pins the deployed
    ///      address, which depends on this contract's nonce, and the contract's own functions
    ///      can move that outside any program. `CREATE2`'s address is fixed by the signed salt
    ///      and initcode, so it carries none.
    function _create(CallPolicy memory policy, uint256 i, bytes memory arg) private {
        _requireOffset(arg, 0x20, 0x60, i); // as in `_call`
        (uint256 value, bytes memory initcode, address expected) = abi.decode(arg, (uint256, bytes, address));
        _authorize(policy, i, StateUpdateType.CREATE, address(0), value, initcode);
        address deployed;
        assembly {
            deployed := create(value, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), DeploymentFailed());
        if (expected != address(0) && deployed != expected) {
            revert ObservationMismatch(i, bytes32(uint256(uint160(expected))), bytes32(uint256(uint160(deployed))));
        }
    }

    /// @dev The read checks. They change no state, so the call policy doesn't see them.
    ///      - `STATICCALL_CHECK`: `(target, data, resultHash)`. Re-runs the read with all
    ///        remaining gas and compares its result hash; a read that reverted in the trace is
    ///        pinned as a failure the same way, if it reverted with data (as for `CALL`).
    ///      - `BALANCE_CHECK`: `(account, balance)`, this contract included (`SELFBALANCE`),
    ///        less the value the trace didn't see (`UNATTRIBUTED_VALUE_SLOT`). Reverts with
    ///        `UnattributedValueSpent` if the balance is below that value: the program spent
    ///        ETH later batch items brought.
    ///        Exact, so anyone who can push ETH to the account (even by `SELFDESTRUCT`) can make
    ///        it fail: pin a balance only when a write depends on it.
    ///      - `CODEHASH_CHECK`: `(account, codehash)`. Pins `EXTCODESIZE` too: the same code hash
    ///        means the same code. An account with no code hashes to 0 until it holds a balance or
    ///        a nonce, then to `keccak256("")`; the two count as equal, so a wei sent to an empty
    ///        address doesn't fail the check (which also means 0 and `keccak256("")` can't be
    ///        told apart).
    function _check(StateUpdateType kind, uint256 i, bytes memory arg) private view {
        bytes32 expected;
        bytes32 actual;
        if (kind == StateUpdateType.STATICCALL_CHECK) {
            address target;
            bytes memory data;
            (target, data, expected) = abi.decode(arg, (address, bytes, bytes32));
            bool success;
            assembly {
                success := staticcall(gas(), target, add(data, 0x20), mload(data), 0, 0)
            }
            if (!success && !_pinnableFailure(0)) revert RevertingContext(i, target, "", data);
            actual = _resultHash(success);
        } else if (kind == StateUpdateType.BALANCE_CHECK) {
            (address account, uint256 balance) = abi.decode(arg, (address, uint256));
            uint256 held = account.balance;
            if (account == address(this)) {
                uint256 unattributed;
                assembly {
                    unattributed := tload(UNATTRIBUTED_VALUE_SLOT)
                }
                require(held >= unattributed, UnattributedValueSpent());
                held -= unattributed;
            }
            (expected, actual) = (bytes32(balance), bytes32(held));
        } else {
            address account;
            (account, expected) = abi.decode(arg, (address, bytes32));
            actual = account.codehash;
            if (actual == _EMPTY_CODEHASH) actual = 0;
            if (expected == _EMPTY_CODEHASH) expected = 0;
        }
        if (actual != expected) revert ObservationMismatch(i, expected, actual);
    }

    /// @dev `keccak256("")`: the code hash of an account with no code that exists.
    bytes32 private constant _EMPTY_CODEHASH = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

    /// @dev Whether the last call's failure may match a pinned failure. Not with value, nor with
    ///      empty return data: the EVM's own failures (a value shortfall, out of gas from the
    ///      settler's gas limit, call depth) return nothing, and the trace didn't see them. So
    ///      only a revert with data can be pinned; the analyzer rejects a caught `revert()`.
    function _pinnableFailure(uint256 value) private pure returns (bool ok) {
        assembly {
            ok := and(iszero(value), gt(returndatasize(), 0))
        }
    }

    /// @dev Reverts with `MalformedOp` unless the word at `at` in `arg` is `offset`: the head
    ///      offset of the op's dynamic field in its canonical encoding.
    function _requireOffset(bytes memory arg, uint256 at, uint256 offset, uint256 i) private pure {
        uint256 word;
        if (arg.length >= at + 0x20) {
            assembly {
                word := mload(add(add(arg, 0x20), at))
            }
        }
        require(word == offset, MalformedOp(i));
    }

    /// @dev `keccak256(abi.encodePacked(success, returndata))` of the last call, hashed in
    ///      scratch memory past the free pointer, which isn't moved.
    function _resultHash(bool success) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, success)
            returndatacopy(add(ptr, 1), 0, returndatasize())
            h := keccak256(ptr, add(returndatasize(), 1))
        }
    }

    /// @dev The last call's return data, copied into memory.
    function _returnData() private pure returns (bytes memory data) {
        uint256 size;
        assembly {
            size := returndatasize()
        }
        data = new bytes(size);
        assembly {
            returndatacopy(add(data, 0x20), 0, size)
        }
    }

    function _rejectNested(uint256, bytes memory, NestedContext memory, CallPolicy memory) private pure {
        revert NestedOutsideTree();
    }

    /// @dev The child checks `pendingChild()` on its caller before applying anything, which is
    ///      what stops a frame from being applied anywhere but this op. The previous value is
    ///      restored afterwards because a cycle can nest pending children on one contract.
    ///      A call to an address without code, or to a permissive fallback, also succeeds, so
    ///      success alone does not show the frame applied; the child must echo its selector.
    function _runNested(uint256 i, bytes memory arg, NestedContext memory ctx, CallPolicy memory policy) private {
        if (ctx.root == bytes32(0)) revert NestedOutsideTree();
        (address target, uint256 value, bytes32 childLeaf) = abi.decode(arg, (address, uint256, bytes32));
        // The cheap structural check first, so a malformed tree reverts with `MissingWitness`
        // before the policy spends budgets or calls out.
        if (ctx.consumed >= ctx.children.length) revert MissingWitness(i);
        _authorize(policy, i, StateUpdateType.NESTED, target, value, "");
        bytes memory callargs =
            abi.encodeCall(IGasKillerNested.applyNested, (ctx.root, childLeaf, ctx.children[ctx.consumed++]));

        bytes32 previous = _pendingChild();
        _setPendingChild(childLeaf);
        bool success;
        bytes32 ack;
        assembly {
            success := call(gas(), target, value, add(callargs, 0x20), mload(callargs), 0, 0)
            if eq(returndatasize(), 0x20) {
                returndatacopy(0, 0, 0x20)
                ack := mload(0)
            }
        }
        _setPendingChild(previous);

        if (!success) {
            uint256 size;
            assembly {
                size := returndatasize()
            }
            bytes memory revertData = new bytes(size);
            assembly {
                returndatacopy(add(revertData, 0x20), 0, size)
            }
            revert RevertingContext(i, target, revertData, callargs);
        }
        if (ack != bytes32(IGasKillerNested.applyNested.selector)) revert NestedNotApplied(i, target);
    }

    /// @notice Validate that `arg` is a canonical, in-bounds ABI encoding of a LOG payload
    /// @dev Reverts with `MalformedLogPayload` on a truncated head, a non-canonical `data` offset, or a
    ///      `data` length that runs past the end of `arg`. `canonicalOffset` is the encoding's head size
    ///      `0x20 * (numTopics + 1)` (0x20 for LOG0, 0x40 for LOG1, ... 0xa0 for LOG4); it is also where the
    ///      `data` length word lives, and every fixed `bytes32` topic sits within the head before it.
    /// @param arg The ABI-encoded LOG payload to validate
    /// @param canonicalOffset The expected offset of the `data` field (equals the encoding's head size)
    function _validateLogArg(bytes memory arg, uint256 canonicalOffset) private pure {
        uint256 len = arg.length;
        // The head (offset word + topics) and the `data` length word must both be readable.
        if (len < canonicalOffset + 0x20) revert MalformedLogPayload();
        uint256 off;
        uint256 dataLen;
        assembly {
            let base := add(arg, 0x20)
            off := mload(base)
            dataLen := mload(add(base, canonicalOffset))
        }
        // Offset must match what abi.encode produces, and the data bytes must fit inside `arg`.
        // `len >= canonicalOffset + 0x20` above makes the subtraction below safe.
        if (off != canonicalOffset) revert MalformedLogPayload();
        if (dataLen > len - canonicalOffset - 0x20) revert MalformedLogPayload();
    }

    /// @notice Thrown when `types` and `args` arrays have different lengths
    error InvalidArguments();

    /// @notice Thrown when a program is run with an empty protected-range list. Every settlement
    ///         protects at least the SDK's own storage, so an empty list means a caller has
    ///         switched protection off, usually by accident.
    error NoProtectedRanges();

    /// @notice Thrown when a program's CALL, CREATE, CREATE2 and NESTED ops together would send
    ///         more than its `CallPolicy.valueCap`
    /// @param index The zero-based position of the op that passed the cap
    /// @param total The program's outgoing value including that op
    /// @param cap The cap
    error OutgoingValueExceeded(uint256 index, uint256 total, uint256 cap);

    /// @notice Thrown when a CALL op targets the running contract with a selector its
    ///         `CallPolicy.allowSelfCall` doesn't allow
    /// @param index The zero-based position of the op
    /// @param selector The call's first 4 bytes, zero-padded when its calldata is shorter
    error SelfCall(uint256 index, bytes4 selector);

    /// @notice Thrown when a LOG operation's payload is not a canonical, in-bounds ABI encoding
    error MalformedLogPayload();

    /// @notice Thrown when a CALL operation's external call reverts
    /// @param index The zero-based position of the failing operation in the batch
    /// @param target The contract address that was called
    /// @param revertData The raw revert data returned by the failed call
    /// @param callargs The calldata that was passed to the failed call
    error RevertingContext(uint256 index, address target, bytes revertData, bytes callargs);

    /// @notice Thrown when a NESTED operation appears in a program settled outside a tree
    error NestedOutsideTree();

    /// @notice Thrown when a NESTED operation has no witness left to hand its child
    /// @param index The zero-based position of the NESTED operation in the batch
    error MissingWitness(uint256 index);

    /// @notice Thrown when a NESTED operation's call succeeds without the child acknowledging it
    /// @param index The zero-based position of the NESTED operation in the batch
    /// @param target The address the NESTED operation called
    error NestedNotApplied(uint256 index, address target);

    /// @notice Thrown when a program finishes with witnesses no NESTED operation consumed
    error UnconsumedWitnesses(uint256 supplied, uint256 consumed);

    /// @notice Thrown when a CREATE or CREATE2 operation returns address(0)
    error DeploymentFailed();

    /// @notice Thrown when something the program pinned from the trace differs at settlement:
    ///         external state moved between the trace and settlement
    /// @param index The zero-based position of the operation
    /// @param expected What the trace observed: a result hash, a balance, a code hash or an
    ///        address, as a word
    /// @param actual What settlement observed, in the same form
    error ObservationMismatch(uint256 index, bytes32 expected, bytes32 actual);

    /// @notice Thrown when a CALL or CREATE payload isn't in its canonical layout, such as the
    ///         one from before result pinning
    /// @param index The zero-based position of the operation
    error MalformedOp(uint256 index);

    /// @notice Thrown when the gas left can't give a CALL op's callee all of its signed
    ///         `gasLimit`. Retrying with a higher gas limit settles it.
    /// @param index The zero-based position of the operation
    /// @param gasLimit The gas the callee must get
    error InsufficientCallGas(uint256 index, uint256 gasLimit);

    /// @notice Thrown when a batch item spent ETH that later items in the batch brought: on its
    ///         own, it couldn't have
    error UnattributedValueSpent();
}

// src/GasKillerSDK.sol

/// @title GasKillerSDK
/// @notice Base contract for Gas Killer targets. Authorises a state transition with a
///         **single** aggregate Schnorr signature verified against a `SchnorrStakeRegistry`
///         (constant gas, non-signer subtraction) and applies the signed state updates.
///
/// @dev The signed message is `sha256(abi.encode(VERSION, transitionIndex, block.chainid,
///      address(this), targetFunction, inputsHash, storageUpdates))` for a transition settled
///      with no ETH, and `sha256(abi.encode(VERSION, transitionIndex, block.chainid,
///      address(this), targetFunction, inputsHash, storageUpdates, value))` for one settled with
///      `value` wei, where `VERSION` is `TransitionDigest.VERSION` (see `TransitionDigest`). It is independent of the signature scheme, so the off-chain
///      digest and the slashing machinery (`GasKillerSlasher`) do not depend on it.
///
///      `inputsHash` commits the quorum to the inputs it traced: caller, anchor block, full calldata,
///      gas limits and EIP-7702 authorizations (see `TransitionDigest.inputsHash` for the preimage).
///      Settlement checks only that it isn't zero, so a signer that leaves it unset fails loudly
///      instead of settling a transition nobody could ever re-execute. Otherwise it is opaque; it
///      exists so a wrong transition can later be re-executed from its signed inputs and
///      attributed to the operators who signed it (see `GasKillerSlasher`).
///
///      Binding the value is what makes inbound ETH safe: a tracked function that credits
///      `msg.value` replays as plain `STORE` updates, so without it anyone could settle a
///      deposit while sending nothing. The two encodings cannot collide because their heads
///      differ in length. The chain id keeps a signature from settling a consumer at the same
///      address on another chain whose registry resolves the same operator keys.
///
///      Both entrypoints are `guardTransition`-protected (see `TransitionGuard`): a `CALL`
///      state update runs arbitrary external code mid-transition, so re-entering
///      `verifyAndUpdate` with the *next* transition's valid signature would otherwise
///      interleave two signed transitions. The same transient flag is queryable as
///      `inTransition()` so external readers can reject mid-transition state.
///
///      Both entrypoints are also `payable`. The value is part of what the quorum signs, so a
///      transition settles only with the value it was analyzed with; see the per-function docs.
///
///      Nested settlement is opt-in through `GasKillerNestedSDK`, so a consumer that never
///      nests does not carry its bytecode; a `NESTED` op settled here reverts.
///
///      Protected storage: every `STORE` a signed program carries is checked, right before it
///      executes, against `gasKillerProtectedRanges()`. A write that would change a protected bit reverts
///      the transition (`StorageGuard.ProtectedSlotWrite`). The SDK always protects its own
///      storage: the transition counter and the whole ERC-7201 namespace of the configuration
///      struct (AVS address, registry, stale-block window), and, behind a proxy, the EIP-1967 slots.
///      Consumers add theirs, such as an `Ownable` owner slot, by overriding `_protectedRanges()`.
///      A write that leaves protected bits unchanged passes, which is what keeps the counter copy
///      gas-analyzer puts in every program working. The counter may also move forward, never
///      back, so a tracked function that bumps it more than once natively still settles
///      (`StorageGuard.COUNTER_SLOT`).
abstract contract GasKillerSDK is
    StateTracker,
    TransitionGuard,
    ERC165,
    IGasKillerSDK,
    IGasKillerSDKBatch,
    IGasKillerValueBound
{
    /// @dev Lives in the ERC-7201 namespace at `STORAGE_LOCATION`, and signed programs may not
    ///      change any slot of that namespace (see `_settlementRanges`). Two rules keep every field
    ///      covered when the struct grows: it must fit in the namespace's 256 slots, and it must
    ///      hold only value types. A mapping or dynamic array here would store its entries at
    ///      keccak-derived slots outside the namespace, where they would be unprotected.
    ///
    ///      **Its setters (`_setAvsAddress`, `_setSchnorrRegistry`, `_setBlockStaleMeasure`) must
    ///      not be called from a `trackState` function.** A tracked function that changes a
    ///      config value carries that write in its program, and settlement rejects it every time
    ///      with `StorageGuard.ProtectedSlotWrite`: the transition can never settle. Call them
    ///      from the constructor, an initializer, or an admin function that is not `trackState`,
    ///      all of which run natively and are never settled. Storing the value already there
    ///      changes nothing and passes.
    struct GasKillerSDKStorage {
        address avsAddress;
        ISchnorrStakeRegistry registry;
        uint96 blockStaleMeasure;
        OutgoingBucket outgoing;
        TokenLimits tokens;
    }

    /// @dev The outgoing-value budget of `GasKillerOutgoingRateLimit`, kept here so that it is
    ///      protected storage: a signed program that could write it could refill its own budget.
    ///      All zero, and never read, in a contract that doesn't use the extension. One slot.
    /// @param limit Most wei the budget holds, which is also what refills over one `period`.
    /// @param available Wei left at `updated`.
    /// @param period Seconds a full refill takes.
    /// @param updated Timestamp `available` was last computed at.
    struct OutgoingBucket {
        uint96 limit;
        uint96 available;
        uint32 period;
        uint32 updated;
    }

    /// @dev The per-token budgets of `TokenRateLimit`, kept here for the same reason as
    ///      `OutgoingBucket`. A fixed array rather than a mapping: a mapping's entries would live
    ///      at keccak-derived slots outside the protected namespace. All zero, and never read, in a
    ///      contract that doesn't use per-token limits. 17 slots.
    /// @param count Tokens in use, the first `count` entries of `buckets`.
    struct TokenLimits {
        uint256 count;
        TokenBucket[8] buckets;
    }

    /// @dev One token's budget: like `OutgoingBucket`, in two slots.
    struct TokenBucket {
        address token;
        uint32 period;
        uint32 updated;
        uint128 limit;
        uint128 available;
    }

    // keccak256(abi.encode(uint256(keccak256("gaskiller.SchnorrGasKillerSDK.storage")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_LOCATION = 0x1d6f9f139320a34a32f3b29eb8638270178e831962a74100c9e8b433f21e1200;

    /// @dev Last slot of the ERC-7201 namespace that starts at `STORAGE_LOCATION`. The formula
    ///      clears the low byte, so the namespace is the 256-slot block ending here, whatever the
    ///      struct's current size.
    uint256 private constant CONFIG_NAMESPACE_END = uint256(STORAGE_LOCATION) | 0xff;

    uint256 private constant DEFAULT_BLOCK_STALE_MEASURE = 300;

    /// @dev The address this code was deployed to. Running anywhere else means a proxy
    ///      delegatecalled it, and settlement then protects the EIP-1967 slots too.
    /// @custom:oz-upgrades-unsafe-allow state-variable-immutable state-variable-assignment
    address private immutable _self = address(this);

    /// @dev The EIP-1967 proxy slots: behind a proxy, a signed `STORE` to the implementation slot
    ///      would replace the contract's code.
    uint256 private constant EIP1967_IMPLEMENTATION =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    uint256 private constant EIP1967_BEACON = 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50;
    uint256 private constant EIP1967_ADMIN = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    error FutureBlockNumber();
    error StaleBlockNumber();
    error InvalidTransitionIndex();
    error MissingInputsHash();
    error InvalidQuorumSignature();
    error EmptyBatch();
    error InsufficientBatchValue(uint256 sent, uint256 required);
    error BlockStaleMeasureOverflow();

    /// @notice Validates the protected-range list once, at deployment.
    /// @dev `_protectedRanges` is `pure`, so the list can't depend on anything a consumer's own
    ///      constructor sets later, and it can't change after deployment. Settlement therefore
    ///      relies on this check instead of repeating it. A malformed list reverts here with
    ///      `StorageGuard.InvalidRanges`. Behind a proxy, the implementation's constructor runs it
    ///      against the same code the proxy executes.
    constructor() {
        StorageGuard.validateRanges(_mergeRanges(false));
        StorageGuard.validateRanges(_mergeRanges(true));
    }

    /// @notice Verify an aggregate Schnorr quorum signature and apply the state updates.
    /// @dev `msg.value` is bound into the digest, so the transition settles only with exactly
    ///      the value the task was analyzed with: a deposit cannot be credited without its ETH,
    ///      and no surplus can be sent. Value moved by `CALL`/`CREATE`/`CREATE2` updates is fixed
    ///      inside the signed `storageUpdates` and paid out of this contract's balance, which
    ///      includes `msg.value`; a shortfall reverts the whole transition (`RevertingContext` for
    ///      a CALL, `DeploymentFailed` for a CREATE/CREATE2).
    /// @param referenceBlockNumber block at which stake/keys are evaluated by the registry.
    /// @param storageUpdates      ABI-encoded `(StateUpdateType[], bytes[])`.
    /// @param transitionIndex     expected `stateTransitionCount() - 1`.
    /// @param targetFunction      selector bound into the digest.
    /// @param inputsHash          commitment to the traced inputs, bound into the digest
    ///                            (see `TransitionDigest.inputsHash`).
    /// @param s                   aggregate Schnorr response scalar.
    /// @param Raddr               aggregate nonce address `address(R)`.
    /// @param nonSigners          operators that did not sign, strictly ascending.
    function verifyAndUpdate(
        uint32 referenceBlockNumber,
        bytes calldata storageUpdates,
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        uint256 s,
        address Raddr,
        address[] calldata nonSigners
    ) external payable guardTransition {
        require(inputsHash != bytes32(0), MissingInputsHash());
        _verifyTransition(
            referenceBlockNumber,
            transitionIndex,
            _digest(transitionIndex, targetFunction, inputsHash, storageUpdates, msg.value),
            s,
            Raddr,
            nonSigners
        );
        // Inline rather than a helper: a helper isn't inlined and costs ~22 gas per settlement.
        // Must match `_guardRanges`.
        StorageGuard.ProtectedRange[] memory ranges;
        if (!_unsafeDisableStorageGuard()) ranges = _settlementRanges();
        _stateChangeHandler(storageUpdates, ranges);
    }

    /// @notice Verify and apply a sequence of independently signed state transitions in
    ///         one transaction, amortizing the intrinsic and cold-access costs across the
    ///         batch (sub-transitions after the first verify at warm-access prices).
    /// @dev Each applied submission is checked exactly as a standalone `verifyAndUpdate`
    ///      would check it — same digest, same registry verification — so batching changes
    ///      nothing for the off-chain signing path. Transitions apply in order; the
    ///      `guardTransition` latch is held across the whole batch, and any failing
    ///      sub-transition reverts the entire batch.
    ///
    ///      A submission whose `transitionIndex` is already settled is SKIPPED (not
    ///      validated, not applied) rather than reverting the batch: settlement is
    ///      permissionless, so a third party who lifts one submission from the mempool
    ///      and settles it standalone could otherwise nullify the whole batch with one
    ///      cheap front-run. An index below the counter was either settled or jumped over
    ///      by a transition that moved the counter forward, so it can never settle.
    ///      Reverts (`InvalidTransitionIndex`) only on a genuine gap — an index above the
    ///      next expected one.
    ///
    ///      Batch assemblers: a `CALL` state update gives its target the gas the trace gave
    ///      it, often all that's left (see `StateChangeHandlerLib`). A greedy/griefing target
    ///      in an early sub-transition can therefore starve every later one in the same batch,
    ///      reverting the whole (atomic) batch — no partial-state hazard, but it does nullify
    ///      the amortization this function exists for.
    ///
    ///      Each submission's digest binds its own `value`, and `msg.value` must cover the sum
    ///      over the submissions actually applied (`InsufficientBatchValue` otherwise), so no
    ///      applied transition is credited ETH the batch did not bring. The check is "covers"
    ///      rather than "equals" because a skipped submission must not revert the batch. The
    ///      surplus, such as a front-run item's share, is refunded to `msg.sender` once every
    ///      update has applied. A sender that can't accept it leaves it in this contract
    ///      rather than reverting the batch.
    /// @param submissions The transitions to apply, in order of ascending transition index.
    function verifyAndUpdateBatch(TaskSubmission[] calldata submissions) external payable guardTransition {
        uint256 len = submissions.length;
        require(len != 0, EmptyBatch());
        // Built once for the whole batch: the list is a compile-time constant, validated at
        // deployment, so every item would rebuild the same thing. Inline, and must match
        // `_guardRanges`, as in `verifyAndUpdate`.
        StorageGuard.ProtectedRange[] memory ranges;
        if (!_unsafeDisableStorageGuard()) ranges = _settlementRanges();
        uint256 required;
        for (uint256 i = 0; i < len; ++i) {
            TaskSubmission calldata sub = submissions[i];
            // Already settled (e.g. front-run or redelivered) → skip, don't poison the batch.
            if (sub.transitionIndex + 1 <= stateTransitionCount()) continue;
            require(sub.inputsHash != bytes32(0), MissingInputsHash());
            required += sub.value;
            // What later items and any surplus brought: this item's trace didn't see it, and it
            // may not spend it.
            uint256 unattributed = msg.value > required ? msg.value - required : 0;
            StateChangeHandlerLib._setUnattributedValue(unattributed);
            _verifyTransition(
                sub.referenceBlockNumber,
                sub.transitionIndex,
                _digest(sub.transitionIndex, sub.targetFunction, sub.inputsHash, sub.storageUpdates, sub.value),
                sub.s,
                sub.Raddr,
                sub.nonSigners
            );
            _stateChangeHandler(sub.storageUpdates, ranges);
            require(address(this).balance >= unattributed, StateChangeHandlerLib.UnattributedValueSpent());
        }
        StateChangeHandlerLib._setUnattributedValue(0);
        require(msg.value >= required, InsufficientBatchValue(msg.value, required));
        if (msg.value > required) {
            // Under the latch, so the refund can't re-enter settlement. A sender that rejects ETH
            // keeps the surplus here rather than reverting a batch the skip exists to protect.
            (bool refunded,) = msg.sender.call{value: msg.value - required}("");
            refunded;
        }
    }

    /// @dev The checks shared by both entrypoints: bumps the transition counter (`trackState`)
    ///      and verifies the transition, but doesn't apply it. Callers must hold the
    ///      `guardTransition` latch and apply the program with `_stateChangeHandler` straight
    ///      after, which keeps the order the same as before: count, check, run.
    ///      `digest` is the caller's `_digest` over the submitted fields.
    function _verifyTransition(
        uint32 referenceBlockNumber,
        uint256 transitionIndex,
        bytes32 digest,
        uint256 s,
        address Raddr,
        address[] calldata nonSigners
    ) private trackState {
        require(referenceBlockNumber < block.number, FutureBlockNumber());
        require((uint256(referenceBlockNumber) + _getBlockStaleMeasure()) >= block.number, StaleBlockNumber());

        require(transitionIndex + 1 == stateTransitionCount(), InvalidTransitionIndex());

        // The digest is rebuilt from the submitted fields, never taken from the caller, so a
        // payload that doesn't match what the quorum signed fails the signature check.
        _verifyQuorum(digest, s, Raddr, nonSigners, referenceBlockNumber);
    }

    function _verifyQuorum(
        bytes32 digest,
        uint256 s,
        address Raddr,
        address[] calldata nonSigners,
        uint32 referenceBlockNumber
    ) private view {
        bool ok = _schnorrRegistry().isValidSignature(digest, s, Raddr, nonSigners, referenceBlockNumber);
        require(ok, InvalidQuorumSignature());
    }

    /// @dev `ranges` is the `_guardRanges()` list, built inline by the entrypoint once per call.
    ///      The opt-out is dispatched here (and in `GasKillerNestedSDK._runProgram`), never by
    ///      the list: an opted-out program ignores `ranges`, and a guarded one with an empty list
    ///      reverts (`NoProtectedRanges`), so the list alone never turns protection off.
    ///      Every CALL, CREATE, CREATE2 and NESTED goes through `_callPolicy()`.
    function _stateChangeHandler(bytes calldata storageUpdates, StorageGuard.ProtectedRange[] memory ranges) private {
        (StateUpdateType[] memory types, bytes[] memory args) = abi.decode(storageUpdates, (StateUpdateType[], bytes[]));
        _beforeProgram();
        CallPolicy memory policy = _callPolicy();
        if (_unsafeDisableStorageGuard()) StateChangeHandlerLib._runStateUpdatesUnguarded(types, args, policy);
        else StateChangeHandlerLib._runStateUpdatesPrevalidated(types, args, ranges, policy);
        _afterProgram();
    }

    /// @notice Override to act right before a signed program runs, after it was verified.
    ///         Does nothing by default. Runs before the program's call policy is built, so
    ///         `_maxOutgoingValue` sees what it sets.
    /// @dev Paired with `_afterProgram`. Programs can nest on one contract (a nested tree can
    ///      re-enter it), so per-program state should be kept per depth, for example in
    ///      transient storage, as `TokenRateLimit` does.
    function _beforeProgram() internal virtual {}

    /// @notice Override to act right after a signed program ran; revert to reject it. Does
    ///         nothing by default.
    function _afterProgram() internal virtual {}

    /// @dev The policy a program runs under: `_maxOutgoingValue`'s cap, the self-call check and
    ///      `_authorizeCall`. Fresh per program, so each transition of a batch has its own cap.
    ///
    ///      None of the policy hooks is told which tracked function a transition is for. The
    ///      quorum names that function and nothing checks it against the program, so a
    ///      per-function rule would only look narrower than it is: every hook must hold for any
    ///      program.
    function _callPolicy() internal view returns (CallPolicy memory) {
        return CallPolicy(_maxOutgoingValue(), 0, _authorizeCall, _allowSelfCall);
    }

    /// @notice Override to let a signed program `CALL` this contract. Rejects every self-call
    ///         by default (`StateChangeHandlerLib.SelfCall`).
    /// @dev Checked by `StateChangeHandlerLib` first, before the op's value is counted against
    ///      `_maxOutgoingValue` and before `_authorizeCall`, so an `_authorizeCall` override that
    ///      leaves out `super` can't drop it. A rejected self-call reverts with `SelfCall` even if
    ///      it would also pass the cap.
    ///      A self-call runs with `msg.sender == address(this)`, so it reaches functions gated
    ///      on it (self-governed setters, `onlyGovernance`-style admin), and a tracked function
    ///      it reaches runs natively, bumping the transition counter outside `StorageGuard`.
    ///      gas-analyzer does emit a tracked function's `this.foo()` (including
    ///      `try this.foo()`) as a self-`CALL`, so a contract whose tracked functions do that
    ///      must allow those selectors, and only those:
    ///      ```
    ///      function _allowSelfCall(bytes4 selector) internal pure override returns (bool) {
    ///          return selector == this.doThing.selector;
    ///      }
    ///      ```
    ///      Internal calls (`foo()`, `_foo()`) are jumps, not `CALL`s, and never get here. Nor
    ///      do `NESTED` ops, which the callee checks against its own signed frame. Keep it
    ///      `pure` where you can: a constant list costs no storage read and can't be changed.
    ///
    ///      Only calls to `address(this)` are covered. Another contract that trusts this one as
    ///      `msg.sender` (a vault gated `onlyRouter`, a sibling in a nested tree, a `ProxyAdmin`
    ///      this contract owns) is reached by an ordinary `CALL`: restrict those in
    ///      `_authorizeCall`.
    ///
    ///      **An allowed selector runs outside the call policy.** Its function runs natively, so
    ///      what it does (its own `CALL`s, ETH it sends on, including the self-call's own value)
    ///      isn't seen by `_authorizeCall`, `_maxOutgoingValue` or an outgoing rate limit. A
    ///      malicious quorum chooses its arguments. Allow only functions that are safe to call
    ///      with any arguments, or that enforce their own limits.
    ///
    ///      The list applies to every program, root and nested frames alike (see `_callPolicy`).
    /// @param selector The first 4 bytes of the call's data, or zero for empty calldata (a plain
    ///        ETH transfer to this contract). Other calldata under 4 bytes, and calldata with
    ///        selector zero and a payload, is rejected before this hook is asked.
    function _allowSelfCall(bytes4 selector) internal view virtual returns (bool) {
        selector;
        return false;
    }

    /// @notice Override to restrict what a signed program may do with this contract's authority.
    ///         Called before every `CALL`, `CREATE`, `CREATE2` and `NESTED` op of a program;
    ///         revert to reject the op, and with it the whole transition. Allows everything by
    ///         default, apart from self-calls, which are rejected before this hook runs unless
    ///         `_allowSelfCall` allows them.
    /// @dev `StorageGuard` only checks `STORE`s. A `CALL` runs real code as this contract, so
    ///      without a policy a quorum that signs a malicious program can, for example:
    ///      - transfer or approve tokens this contract holds;
    ///      - send this contract's ETH through a `CALL`, `CREATE`, `CREATE2` or `NESTED` value;
    ///      - call this contract's own functions gated on `msg.sender == address(this)`, if
    ///        `_allowSelfCall` allows their selectors.
    ///
    ///      A signed program doesn't carry the user's arguments or `msg.sender`, and honest
    ///      programs often call targets only known at run time, so the policy is code rather than
    ///      a list: check what the tracked functions can legitimately do. The hook is not `view`,
    ///      so it can keep state, such as a rate limit. For example, to allow tokens out only to
    ///      a known payee:
    ///      ```
    ///      function _authorizeCall(uint256 index, StateUpdateType, address target, uint256, bytes memory data)
    ///          internal override
    ///      {
    ///          if (target == address(token) && !_isTransferToPayee(data)) revert DisallowedCall(index);
    ///      }
    ///      ```
    ///      Per-program value totals are capped with `_maxOutgoingValue`, which runs first.
    ///
    ///      **This only sees what the program's own ops do.** A quorum can also `STORE` into this
    ///      contract's own state (a balance mapping can't be protected) and then withdraw through
    ///      the contract's normal functions in a later transaction, which no call policy sees.
    /// @param index The op's position in the program.
    /// @param kind `CALL`, `CREATE`, `CREATE2` or `NESTED`.
    /// @param target The callee; zero for `CREATE`/`CREATE2`.
    /// @param value Wei the op sends.
    /// @param data The calldata of a `CALL`, the initcode of a `CREATE`/`CREATE2`, empty for a
    ///        `NESTED` op (the callee checks its own signed frame). **Read it, never write it**:
    ///        it is the buffer the op runs from, so a change would run a call nobody signed.
    function _authorizeCall(uint256 index, StateUpdateType kind, address target, uint256 value, bytes memory data)
        internal
        virtual {}

    /// @notice Override to cap the wei one signed program may send out of this contract, summed
    ///         over its `CALL`, `CREATE`, `CREATE2` and `NESTED` ops. A program that would send
    ///         more reverts with `StateChangeHandlerLib.OutgoingValueExceeded`. Unlimited by
    ///         default.
    /// @dev Read once per program, before it runs. The total counts what the program sends,
    ///      whatever `msg.value` brought in. Value sent to this contract itself, by a self-call
    ///      `_allowSelfCall` allowed, stays here and doesn't count; what the allowed function then
    ///      sends natively isn't counted either. Each item of a batch, and each frame of a nested
    ///      tree, is capped on its own.
    ///
    ///      **Not a drain bound.** A malicious quorum can sign any number of transitions, or batch
    ///      items, each with its own cap. This guards against an honest program sending more than
    ///      intended; to bound outflow over time, use an outgoing rate limit.
    function _maxOutgoingValue() internal view virtual returns (uint256) {
        return type(uint256).max;
    }

    /// @notice The storage ranges a signed program may not change: the SDK's own slots merged
    ///         with the consumer's `_protectedRanges()`, in ascending order. Empty when the
    ///         consumer has opted out of the check (`_unsafeDisableStorageGuard`); a guarded
    ///         contract always lists at least the SDK's two ranges, five behind a proxy.
    /// @dev A compile-time constant of this contract's code, validated once by the constructor
    ///      (see `constructor`), so it can't be malformed once deployed. Prefixed like no other
    ///      SDK getter because a generic `protectedRanges` could already exist in a consumer.
    function gasKillerProtectedRanges() external view returns (StorageGuard.ProtectedRange[] memory) {
        return _guardRanges();
    }

    /// @dev The list settlement checks against: `_settlementRanges()`, or empty, without building
    ///      it, when the consumer has opted out. The two settlement entry points build the same
    ///      list inline, for gas. Only the list; whether STOREs are checked is decided by
    ///      `_stateChangeHandler`.
    function _guardRanges() private view returns (StorageGuard.ProtectedRange[] memory ranges) {
        if (!_unsafeDisableStorageGuard()) ranges = _settlementRanges();
    }

    /// @notice **Unsafe.** Override to return true to stop settlement checking signed STOREs
    ///         against protected storage. Saves about 1,800 gas per call (2,900 behind a proxy),
    ///         70 per transition (550 behind a proxy), 500 per declared range, and about 280 per
    ///         STORE (see `bench/SettlementGas.t.sol`).
    /// @dev With the check off, a quorum that signs a malicious program can overwrite any slot of
    ///      this contract: an owner, an upgrade slot, the transition counter (replaying old
    ///      transitions) and the SDK's own configuration, including the registry that
    ///      verifies signatures and the rate-limit budgets (`OutgoingRateLimit`, `TokenRateLimit`),
    ///      which a program could then refill before spending them: the rate limits stay in the
    ///      code but bound nothing. Opt out only if the contract's correctness already rests on
    ///      trusting the quorum completely, for example one with no owner, no upgrade path and
    ///      nothing else a rewrite could take over.
    ///
    ///      The function is `pure`, so the choice is fixed in the contract's code: no signed
    ///      program, owner or setter can switch it at runtime. It applies to `verifyAndUpdate`,
    ///      `verifyAndUpdateBatch` and nested settlement alike, and `gasKillerProtectedRanges`
    ///      returns an empty list so off-chain tooling can see it. `_protectedRanges` is ignored
    ///      while it returns true, though the constructor still validates it.
    function _unsafeDisableStorageGuard() internal pure virtual returns (bool) {
        return false;
    }

    /// @notice Storage the consumer wants protected from signed programs. Override to add slots.
    /// @dev Return inclusive `[start, end]` ranges in strictly ascending order, not overlapping
    ///      each other or the SDK's own slots (see `gasKillerProtectedRanges`). Use `StorageGuard.FULL` to
    ///      protect whole slots, or a narrower mask on a single slot to protect part of a packed
    ///      slot. The function is `pure`, so the list is a constant of the contract's code: it
    ///      can't read storage or immutables, and the constructor validates it once, so a
    ///      malformed list makes deployment revert with `StorageGuard.InvalidRanges`. For example:
    ///      ```
    ///      function _protectedRanges() internal pure override returns (StorageGuard.ProtectedRange[] memory r) {
    ///          r = new StorageGuard.ProtectedRange[](1);
    ///          r[0] = StorageGuard.ProtectedRange(0, 0, StorageGuard.FULL); // Ownable._owner
    ///      }
    ///      ```
    ///
    ///      Behind a proxy the SDK already protects the EIP-1967 slots: don't list them, as the
    ///      overlap fails deployment. A tracked function that upgrades the contract can't be settled.
    ///      Other upgrade or initializer state is still yours to list, such as OpenZeppelin
    ///      `Initializable`'s slot (resetting it re-opens `initialize`) or a non-EIP-1967 proxy's.
    function _protectedRanges() internal pure virtual returns (StorageGuard.ProtectedRange[] memory) {
        return new StorageGuard.ProtectedRange[](0);
    }

    /// @dev The list every program is checked against: the consumer's ranges with the SDK's fixed
    ///      ranges merged in by start. Not virtual, so a consumer cannot drop the SDK's own
    ///      protection. The constructor validates the result once, so a consumer list that is
    ///      unsorted or collides with an SDK range makes deployment revert instead of failing open.
    ///      Settlement doesn't re-validate: the list is one of two constants of the code, with and
    ///      without the proxy slots, and the constructor checked both.
    ///
    ///      Behind a proxy (this code running at an address other than the one it was deployed
    ///      to, as a delegatecall does) the EIP-1967 implementation, beacon and admin slots are
    ///      protected too; elsewhere nothing reads them, so they are left out. The SDK ranges are
    ///      constants in ascending order (config namespace, the EIP-1967 slots, counter), so the
    ///      merge is one copy pass split at their starts. Consumer entries keep their relative
    ///      order, so a consumer list that descends or overlaps still does after the merge and
    ///      still fails validation. Each pass compares its position with the end before reading.
    function _settlementRanges() internal view returns (StorageGuard.ProtectedRange[] memory) {
        return _mergeRanges(address(this) != _self);
    }

    /// @dev `_settlementRanges` for a contract running behind a proxy (`proxied`) or not. Pure,
    ///      so the constructor can validate both.
    function _mergeRanges(bool proxied) private pure returns (StorageGuard.ProtectedRange[] memory out) {
        StorageGuard.ProtectedRange[] memory consumer = _protectedRanges();
        out = _pointerArray(consumer.length + (proxied ? 5 : 2));
        uint256 configEnd = CONFIG_NAMESPACE_END;
        // The SDK's ranges, ascending: the config namespace (the whole of it, not the struct's
        // current slots, so a field added later is covered), the EIP-1967 slots behind a proxy,
        // and the counter. Before each, the consumer entries starting below it.
        assembly ("memory-safe") {
            // Copies consumer entries from `src` that start below `start`.
            function below(src, end, dst, start) -> s, d {
                s := src
                d := dst
                for {} lt(s, end) {} {
                    let r := mload(s)
                    if iszero(lt(mload(r), start)) { break }
                    mstore(d, r)
                    s := add(s, 0x20)
                    d := add(d, 0x20)
                }
            }
            // Appends a new full-mask range `[start, end]` at `dst`.
            function put(dst, start, end) -> d {
                let r := mload(0x40)
                mstore(r, start)
                mstore(add(r, 0x20), end)
                mstore(add(r, 0x40), not(0))
                mstore(0x40, add(r, 0x60))
                mstore(dst, r)
                d := add(dst, 0x20)
            }
            let src := add(consumer, 0x20)
            let end := add(src, shl(5, mload(consumer)))
            let dst := add(out, 0x20)
            src, dst := below(src, end, dst, STORAGE_LOCATION)
            dst := put(dst, STORAGE_LOCATION, configEnd)
            if proxied {
                src, dst := below(src, end, dst, EIP1967_IMPLEMENTATION)
                dst := put(dst, EIP1967_IMPLEMENTATION, EIP1967_IMPLEMENTATION)
                src, dst := below(src, end, dst, EIP1967_BEACON)
                dst := put(dst, EIP1967_BEACON, EIP1967_BEACON)
                src, dst := below(src, end, dst, EIP1967_ADMIN)
                dst := put(dst, EIP1967_ADMIN, EIP1967_ADMIN)
            }
            src, dst := below(src, end, dst, STATE_TRACKER_STORAGE_LOCATION)
            dst := put(dst, STATE_TRACKER_STORAGE_LOCATION, STATE_TRACKER_STORAGE_LOCATION)
            for {} lt(src, end) {} {
                mstore(dst, mload(src))
                src := add(src, 0x20)
                dst := add(dst, 0x20)
            }
        }
    }

    /// @dev A `ProtectedRange[]` of `length` uninitialized pointers: `new ProtectedRange[](n)`
    ///      would also allocate and zero a struct behind every slot, and callers set every pointer.
    function _pointerArray(uint256 length) private pure returns (StorageGuard.ProtectedRange[] memory a) {
        assembly ("memory-safe") {
            a := mload(0x40)
            mstore(a, length)
            mstore(0x40, add(add(a, 0x20), shl(5, length)))
        }
    }

    /// @notice Query if a contract implements an interface
    /// @dev Supports ERC-165, IGasKillerSDK detection (the router's preflight
    ///      probes the schnorr `verifyAndUpdate` selector before submitting), and the
    ///      IGasKillerSDKBatch batching/latch extension. Defers to `super` so a
    ///      contract inheriting both this SDK and another OpenZeppelin ERC-165 module reports
    ///      the union of both ID sets.
    /// @param interfaceId The interface identifier, as specified in ERC-165
    /// @return `true` if the contract implements `interfaceId` and `false` otherwise
    function supportsInterface(bytes4 interfaceId) public view virtual override(ERC165, IERC165) returns (bool) {
        return interfaceId == type(IGasKillerSDK).interfaceId || interfaceId == type(IGasKillerSDKBatch).interfaceId
            || interfaceId == type(IGasKillerValueBound).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @notice Compute the expected message hash for a transition settled with no ETH
    /// @dev The digest is scheme-agnostic. Off-chain code can compare this against each digest
    ///      format to learn which one a deployed consumer signs.
    /// @param transitionIndex The transition index
    /// @param targetFunction The target function selector
    /// @param inputsHash The commitment to the traced inputs (`TransitionDigest.inputsHash`)
    /// @param storageUpdates The ABI-encoded storage updates
    /// @return The expected SHA-256 hash
    function getMessageHash(
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        bytes calldata storageUpdates
    ) external view returns (bytes32) {
        return _digest(transitionIndex, targetFunction, inputsHash, storageUpdates, 0);
    }

    /// @notice Compute the expected message hash for a transition settled with `value` wei
    /// @dev Named apart from `getMessageHash` because an overload would rename the generated
    ///      off-chain binding of the existing function.
    /// @param transitionIndex The transition index
    /// @param targetFunction The target function selector
    /// @param inputsHash The commitment to the traced inputs (`TransitionDigest.inputsHash`)
    /// @param storageUpdates The ABI-encoded storage updates
    /// @param value The `msg.value` the transition settles with
    /// @return The expected SHA-256 hash
    function getMessageHashWithValue(
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        bytes calldata storageUpdates,
        uint256 value
    ) external view returns (bytes32) {
        return _digest(transitionIndex, targetFunction, inputsHash, storageUpdates, value);
    }

    /// @dev Shared with `NestedFrames.rootLeaf` and `GasKillerSlasher` through `TransitionDigest`.
    function _digest(
        uint256 transitionIndex,
        bytes4 targetFunction,
        bytes32 inputsHash,
        bytes calldata storageUpdates,
        uint256 value
    ) private view returns (bytes32) {
        return TransitionDigest.digestCalldata(
            transitionIndex, block.chainid, address(this), targetFunction, inputsHash, storageUpdates, value
        );
    }

    /// @inheritdoc TransitionGuard
    function inTransition() public view override(TransitionGuard, IGasKillerSDKBatch) returns (bool locked) {
        return TransitionGuard.inTransition();
    }

    function schnorrRegistry() external view returns (address) {
        return address(_schnorrRegistry());
    }

    function avsAddress() external view returns (address) {
        return _sto().avsAddress;
    }

    function blockStaleMeasure() external view returns (uint256) {
        return _getBlockStaleMeasure();
    }

    /// @notice Sets the AVS service manager this contract is scoped to.
    /// @dev **Do not call from a `trackState` function**: see `GasKillerSDKStorage`.
    function _setAvsAddress(address _avsAddress) internal {
        _sto().avsAddress = _avsAddress;
    }

    /// @notice Sets the registry that verifies quorum signatures for this contract.
    /// @dev **Do not call from a `trackState` function**: see `GasKillerSDKStorage`.
    function _setSchnorrRegistry(address _registry) internal {
        _sto().registry = ISchnorrStakeRegistry(_registry);
    }

    function _schnorrRegistry() internal view returns (ISchnorrStakeRegistry) {
        return _sto().registry;
    }

    /// @notice Sets how many blocks old a settlement's reference block may be (0 means the
    ///         default of 300).
    /// @dev **Do not call from a `trackState` function**: see `GasKillerSDKStorage`.
    function _setBlockStaleMeasure(uint256 _blockStaleMeasure) internal {
        require(_blockStaleMeasure <= type(uint96).max, BlockStaleMeasureOverflow());
        _sto().blockStaleMeasure = uint96(_blockStaleMeasure);
    }

    function _getBlockStaleMeasure() internal view returns (uint256) {
        uint256 v = _sto().blockStaleMeasure;
        return v == 0 ? DEFAULT_BLOCK_STALE_MEASURE : v;
    }

    /// @dev Storage of `GasKillerOutgoingRateLimit`'s budget. Not for other use.
    function _outgoingBucket() internal view returns (OutgoingBucket storage) {
        return _sto().outgoing;
    }

    /// @dev Storage of `TokenRateLimit`'s budgets. Not for other use.
    function _tokenLimits() internal view returns (TokenLimits storage) {
        return _sto().tokens;
    }

    function _sto() private pure returns (GasKillerSDKStorage storage $) {
        assembly {
            $.slot := STORAGE_LOCATION
        }
    }
}

// src/libraries/OutgoingRateLimit.sol

/// @title OutgoingRateLimit
/// @notice A token bucket over the ETH signed programs send out of a `GasKillerSDK` contract: at
///         most `limit` wei per `period`, refilling continuously, so a compromised quorum can
///         drain at most that instead of the whole balance at once.
/// @dev Runs on the SDK's `OutgoingBucket` (`GasKillerSDK._outgoingBucket()`), which lives in the
///      SDK's protected config namespace: a signed program can't refill it with a `STORE`. Call
///      `spend` from `_authorizeCall` for every op. It skips ops that send nothing and ops whose
///      target is the contract itself (an allowed self-call keeps its value). The drop-in
///      contracts in `src/extensions/GasKillerOutgoingRateLimit.sol` do exactly that.
///
///      All of a contract's programs share the bucket, whether they settle alone, in a batch or
///      as frames of a nested tree. Signed programs spend from it op by op. The contract's own
///      functions, called natively, spend from it only inside a `beginNative` / `endNative`
///      window (the drop-ins' `limitsOutflow`): without one, a balance a program credits with a
///      `STORE` and the contract later pays out isn't limited. It limits ETH only; a token transfer moves no
///      value, so restrict those in `_authorizeCall`. Timestamps are kept in 32 bits, which holds
///      until 2106.
library OutgoingRateLimit {
    /// @notice An op would send more than the budget holds.
    /// @param index The op's position in its program.
    /// @param value Wei the op sends.
    /// @param available Wei the budget held.
    error OutgoingRateLimitExceeded(uint256 index, uint256 value, uint256 available);

    /// @notice A function wrapped in `limitsOutflow` sent more than the budget holds.
    /// @param value Wei the function sent out, net of what it received.
    /// @param available Wei the budget held.
    error NativeOutflowRateLimitExceeded(uint256 value, uint256 available);

    /// @notice A limit above `type(uint96).max`, or a period of zero or above `type(uint32).max`.
    error InvalidOutgoingRateLimit();

    /// @notice The budget was set to `limit` wei per `period` seconds.
    event OutgoingRateLimitSet(uint256 limit, uint256 period);

    /// @notice Sets the limit and period. The first call fills the budget; a later one keeps what
    ///         the budget holds now, capped at the new limit, so lowering the limit during a drain
    ///         doesn't hand out a fresh budget, and raising it refills at the new rate from there.
    /// @dev **Do not call from a `trackState` function**, for the same reason as the SDK's config
    ///      setters: the budget is protected storage, so a program carrying the write can never
    ///      settle. Call it from a constructor, an initializer or an admin function that is not
    ///      `trackState`. Until it is called, the budget is empty and every op that sends value
    ///      reverts; behind a proxy, call it from the initializer.
    /// @param limit Most wei signed programs may send in one `period`; zero sends none.
    /// @param period Seconds over which the full `limit` refills.
    function set(GasKillerSDK.OutgoingBucket storage b, uint256 limit, uint256 period) internal {
        require(limit <= type(uint96).max && period != 0 && period <= type(uint32).max, InvalidOutgoingRateLimit());
        uint256 available = limit;
        uint256 updated = block.timestamp;
        if (b.period != 0) {
            uint256 word;
            assembly ("memory-safe") {
                word := sload(b.slot)
            }
            (uint256 held, uint256 heldSince) = _refilled(word);
            if (held < available) {
                available = held;
                // The carried-over remainder is time accrued at the old rate, so keep it only
                // while the rate is the same: at a higher one it would credit at once.
                if (limit == b.limit && period == b.period) updated = heldSince;
            }
        }
        b.limit = uint96(limit);
        b.available = uint96(available);
        b.period = uint32(period);
        b.updated = uint32(updated);
        emit OutgoingRateLimitSet(limit, period);
    }

    /// @notice Spends `value` from the budget, or reverts with `OutgoingRateLimitExceeded`.
    ///         Spends nothing when `value` is zero or `target` is the running contract itself:
    ///         value an allowed self-call sends stays in the contract.
    /// @dev One `SLOAD` and one `SSTORE` of the packed slot. Solidity packs the struct from the
    ///      low bits up: `limit` (0-95), `available` (96-191), `period` (192-223), `updated`
    ///      (224-255). `test_bucketPackingMatchesTheStruct` pins that.
    function spend(GasKillerSDK.OutgoingBucket storage b, uint256 index, address target, uint256 value) internal {
        if (value == 0 || target == address(this)) return;
        // Inlined rather than shared with `spendNative` through `_take`: this runs on every op
        // that sends value, and the shared helper costs about 80 gas more per op.
        uint256 word;
        assembly ("memory-safe") {
            word := sload(b.slot)
        }
        (uint256 left, uint256 updated) = _refilled(word);
        if (value > left) revert OutgoingRateLimitExceeded(index, value, left);
        // Keep `limit` and `period`; replace `available` and `updated`. `left - value` can't
        // underflow (checked just above) and fits in 96 bits because `left` never exceeds `limit`;
        // `updated` is a 32-bit timestamp.
        unchecked {
            word = (word & _KEEP) | ((left - value) << 96) | (updated << 224);
        }
        assembly ("memory-safe") {
            sstore(b.slot, word)
            // Counted for `endNative`, so a window around this program doesn't charge it again.
            tstore(_NATIVE_CHARGED, add(tload(_NATIVE_CHARGED), value))
        }
    }

    /// @notice Spends `value` that one of the contract's own functions sent, or reverts with
    ///         `NativeOutflowRateLimitExceeded`. Spends nothing when `value` is zero.
    /// @dev For payout paths outside signed programs, so that a balance a program credits with a
    ///      `STORE` can't be withdrawn faster than the budget allows. Usually reached through
    ///      `beginNative` / `endNative`, which measure the value rather than trusting the caller
    ///      to count every transfer.
    function spendNative(GasKillerSDK.OutgoingBucket storage b, uint256 value) internal {
        if (value == 0) return;
        (bool ok, uint256 left) = _take(b, value);
        if (!ok) revert NativeOutflowRateLimitExceeded(value, left);
    }

    /// @notice Opens a measuring window around one of the contract's own functions: returns its
    ///         ETH balance as the function starts, the call's `msg.value` included.
    /// @dev `msg.value` is already in the balance and isn't excluded: every window in one call
    ///      sees the same `msg.value`, so excluding it would let one deposit offset the payout of
    ///      each limited function the call runs. So ETH a limited function receives with its call
    ///      and sends on is charged; only ETH that arrives during the window offsets a send.
    /// @return baseline The ETH balance as the window opens.
    /// @return charged What windows have charged so far in this transaction, for `endNative`.
    function beginNative() internal view returns (uint256 baseline, uint256 charged) {
        assembly ("memory-safe") {
            charged := tload(_NATIVE_CHARGED)
        }
        return (address(this).balance, charged);
    }

    /// @notice Closes the window `beginNative` opened: spends the net decrease of the contract's
    ///         ETH balance since then.
    /// @dev Net: ETH the function received offsets ETH it sent, so unwrapping WETH held by the
    ///      contract and sending the ETH on isn't charged here; limit WETH as a token too. A
    ///      window nested in another (one limited function calling another, possibly through a
    ///      callback) charges its own outflow; the window around it charges only what it sent
    ///      beyond that, so nothing is charged twice and an outer inflow can't cover an inner send.
    function endNative(GasKillerSDK.OutgoingBucket storage b, uint256 baseline, uint256 charged) internal {
        uint256 total;
        assembly ("memory-safe") {
            total := tload(_NATIVE_CHARGED)
        }
        // `total - charged`: what windows inside this one charged.
        uint256 covered = address(this).balance + (total - charged);
        if (covered < baseline) {
            uint256 value = baseline - covered;
            spendNative(b, value);
            assembly ("memory-safe") {
                tstore(_NATIVE_CHARGED, add(total, value))
            }
        }
    }

    /// @dev Takes `value` from the budget if it holds that much, as `spend` does inline. One
    ///      `SLOAD`, and one `SSTORE` when it does.
    function _take(GasKillerSDK.OutgoingBucket storage b, uint256 value) private returns (bool ok, uint256 left) {
        uint256 word;
        assembly ("memory-safe") {
            word := sload(b.slot)
        }
        uint256 updated;
        (left, updated) = _refilled(word);
        if (value > left) return (false, left);
        // Keep `limit` and `period`; replace `available` and `updated`, as `spend` does.
        unchecked {
            word = (word & _KEEP) | ((left - value) << 96) | (updated << 224);
        }
        assembly ("memory-safe") {
            sstore(b.slot, word)
        }
        return (true, left);
    }

    /// @notice What the budget holds now, its limit and its period.
    function allowance(GasKillerSDK.OutgoingBucket storage b)
        internal
        view
        returns (uint256 available, uint256 limit, uint256 period)
    {
        uint256 word;
        assembly ("memory-safe") {
            word := sload(b.slot)
        }
        (available,) = _refilled(word);
        return (available, uint96(word), uint32(word >> 192));
    }

    /// @dev Transient running total of what native windows have charged in this transaction.
    ///      keccak256("gaskiller.OutgoingRateLimit.nativeCharged").
    bytes32 private constant _NATIVE_CHARGED = 0x5ed743e67466768939762aa6e4ef54f7960c929570346f1a66cc31313be87a77;

    /// @dev The `limit` and `period` bits of the packed slot.
    uint256 private constant _KEEP = uint256(type(uint96).max) | (uint256(type(uint32).max) << 192);

    /// @dev `available` plus the refill since `updated`, up to `limit`, and the timestamp to store
    ///      with it. An unset budget (zero limit and period) holds nothing.
    ///      The refill rounds down, so the timestamp moves forward only by the time the credited
    ///      wei took to accrue: the remainder carries over to the next spend instead of being lost.
    ///      Otherwise spends closer together than `period / limit` seconds would each credit
    ///      nothing, and the budget would never refill. Once the budget is full there is nothing
    ///      to carry, and the timestamp is now.
    ///      Unchecked: `elapsed` doesn't underflow because `updated` is never ahead of the clock
    ///      (until the 32-bit timestamp wraps in 2106), its product with a 96-bit limit fits in
    ///      128 bits, `period` is nonzero whenever the division runs, and so is `limit` when the
    ///      budget isn't full. The carried time is under `elapsed`, so `updated` stays at or after
    ///      its old value.
    function _refilled(uint256 word) private view returns (uint256 available, uint256 updated) {
        unchecked {
            uint256 limit = uint96(word);
            uint256 period = uint32(word >> 192);
            uint256 now_ = uint32(block.timestamp);
            uint256 elapsed = now_ - (word >> 224);
            if (elapsed >= period) return (limit, now_);
            uint256 accrued = elapsed * limit;
            available = uint96(word >> 96) + accrued / period;
            if (available >= limit) return (limit, now_);
            updated = now_ - (accrued % period) / limit;
        }
    }
}

// src/libraries/TokenRateLimit.sol

/// @title TokenRateLimit
/// @notice Per-token rate limits on the ERC-20 tokens signed programs move out of a `GasKillerSDK`
///         contract: for each listed token, at most `limit` per `period`, refilling continuously,
///         like `OutgoingRateLimit` for ETH. Up to `MAX_TOKENS` tokens; unlisted tokens are not
///         limited.
/// @dev Measured, not decoded. A token can leave through `transfer`, through `transferFrom` by a
///      contract holding an allowance (a router pulling during a signed `CALL`), or through
///      anything else the token implements, so the library reads `balanceOf(this)` for every
///      listed token right before each op that runs code (`beforeOp`, from `_authorizeCall`) and
///      again when the program ends (`endProgram`), and charges every decrease between two
///      readings. Tokens one op receives never offset what another op sends, so proceeds of a
///      borrow, an unwound position or a deposit that land here and are sent on are charged. A
///      program that runs no code can't move tokens (see below for this contract itself) and
///      reads nothing. Only this contract's balance of a listed token is measured: a single
///      `CALL` that unwinds a position or borrows straight to another recipient moves nothing
///      here, so list position tokens too, and reject calls to lending and debt markets (anything
///      that can pay out against this contract's position or credit) in `_authorizeCall`.
///
///      An approval moves nothing until it is used, possibly after the program. So `beforeOp`
///      also records every `approve`, `increaseAllowance` and `decreaseAllowance` call to a
///      listed token, with the spender's allowance before it, and `endProgram` charges
///      any allowance left above that. Approving the same spender again keeps one record, with
///      the lowest allowance seen before its approvals, so an allowance left standing is charged
///      once however many times it was set. Approving a router that then pulls the tokens is charged
///      once, through the balance; an approval left standing is charged in full, so an unlimited
///      one always reverts. A call to a listed token with any other function could grant an
///      allowance another way (`increaseApproval`, `authorizeOperator`, `approveAndCall`), so
///      `beforeOp` flags it and the drop-ins reject it. An allowance system outside the token,
///      such as Permit2, isn't seen at all: reject calls to it in `_authorizeCall`.
///
///      Wire it up with `begin` in `_beforeProgram`, `beforeOp` in `_authorizeCall` and
///      `endProgram` in `_afterProgram`; the drop-ins in `src/extensions/` do. Programs can nest on
///      one contract, so the per-program state is kept in transient storage per depth.
///
///      Within one op, receipts still offset sends: a called contract holding an allowance can
///      pull tokens out and have a third party pay as much in (a public `harvest()`, a vault
///      withdrawal it was approved for) in the same `CALL`, and a recipient's callback (an
///      ERC-777 hook) can call back into this contract's own deposit function, getting credited
///      for tokens that offset the send. So don't let programs hand allowances to untrusted
///      contracts, on listed tokens or on unlisted position tokens, and if the contract takes
///      deposits, don't let programs call untrusted contracts or send hooked tokens to them. A
///      `transferFrom` into this contract is a deposit and offsets nothing even within an op
///      (see `beforeOp`); one between two others is flagged. Users' allowances on unlisted
///      tokens aren't guarded at all. A native window (`snapshot`) has no ops, so it charges its
///      net decrease: what the function receives offsets what it sends, also when a signed op
///      reaches it.
///
///      An allowance left standing is charged when the program ends, and again through the
///      balance when a later program has the spender pull it. A program or window nested in
///      another charges its own outflow, and lowers the readings around it by that much, so the
///      one around it charges only what it moved beyond that.
///
///      A token is recognized by the address it is listed under. Don't list a token that can also
///      be reached through a second address sharing its balances and allowances (a legacy proxy
///      or alias): calls to that address aren't seen as calls to the token. `set` rejects
///      this contract itself: the snapshot is taken at the first op that runs code, so `STORE`
///      ops before it could move its own token balance unmeasured.
///
///      The budgets live in the SDK's protected config namespace (`GasKillerSDK._tokenLimits()`),
///      so a signed program can't refill them with a `STORE`. All of the contract's programs
///      share them. Signed programs are charged. The contract's own functions, called natively, are
///      charged only inside a `begin` / `snapshot` / `endProgram` window (the drop-ins'
///      `limitsOutflow`): without one, a balance a program credits with a `STORE` and the
///      contract later pays out isn't charged.
library TokenRateLimit {
    /// @notice A program's outflow of `token` (the decreases over each op, or a window's net
    ///         decrease), with allowances it left standing, exceeds the token's budget.
    error TokenRateLimitExceeded(address token, uint256 amount, uint256 available);

    /// @notice A token with no code, this contract itself, a limit above `type(uint128).max`, or
    ///         a period of zero or above `type(uint32).max`.
    error InvalidTokenRateLimit();

    /// @notice All `MAX_TOKENS` entries are in use.
    error TooManyRateLimitedTokens();

    /// @notice `beforeOp` or `endProgram` ran outside a program: `begin` wasn't called first.
    error TokenRateLimitNotBegun();

    /// @notice `set` or `clear` ran while a program was running, through a callback.
    error TokenRateLimitChangedMidProgram();

    /// @notice A signed `CALL` to a listed token with a function the limit can't account for
    ///         (see `beforeOp`). Raised by the drop-ins in `src/extensions/`.
    /// @param index The op's position in its program.
    error UnrecognizedTokenCall(uint256 index, address token, bytes4 selector);

    event TokenRateLimitSet(address indexed token, uint256 limit, uint256 period);
    event TokenRateLimitCleared(address indexed token);

    /// @notice The most tokens one contract can limit; the length of `TokenLimits.buckets`.
    uint256 internal constant MAX_TOKENS = 8;

    bytes4 private constant _APPROVE = IERC20.approve.selector;
    bytes4 private constant _INCREASE_ALLOWANCE = bytes4(keccak256("increaseAllowance(address,uint256)"));
    bytes4 private constant _DECREASE_ALLOWANCE = bytes4(keccak256("decreaseAllowance(address,uint256)"));
    bytes4 private constant _TRANSFER = IERC20.transfer.selector;
    bytes4 private constant _TRANSFER_FROM = IERC20.transferFrom.selector;

    /// @dev Transient storage. `_DEPTH` holds the depth of the running program, and each depth
    ///      has a region at `_DEPTH + (depth << 64)`:
    ///      - word 0, the head: bit 0 set once the snapshot is taken, bits 1-8 the number of
    ///        tokens in it, bits 16 and up the number of approvals recorded;
    ///      - four words per snapshotted token i, from word `1 + 4i`: the token, its balance at
    ///        the last reading, what is charged to it so far, and its balance at the snapshot;
    ///        deposits and inner programs move the first and last together;
    ///      - three words per approved (token, spender) pair j, from word `_APPROVALS + 3j`: the
    ///        token's index in the snapshot, the spender, and the lowest allowance the spender had
    ///        right before any of its approvals.
    ///      `endProgram` zeroes the head and every charge word, so the region is clean for the next
    ///      program at that depth.
    ///      Depth 0 means no program is running and has no region: its address would be `_DEPTH`
    ///      itself, so `_region` reverts there.
    ///      `_DEPTH` is keccak256("gaskiller.TokenRateLimit.depth"), written out for assembly.
    bytes32 private constant _DEPTH = 0x4df36f89fc12c0e682f8b2d99add7fca126f9125095d9173ca32d3ee48882030;

    uint256 private constant _APPROVALS = 1 + 4 * MAX_TOKENS;

    // ------------------------------------------------------------------ configuration

    /// @notice Limits `token` to `limit` per `period`, adding it to the list or updating it. A
    ///         newly added token starts with a full budget; updating one keeps what its budget
    ///         holds now, capped at the new limit, so lowering a limit during a drain doesn't hand
    ///         out a fresh budget.
    /// @dev **Do not call from a `trackState` function**: the budgets are protected storage, so a
    ///      program carrying the write can never settle. Reverts while a program is running
    ///      (`TokenRateLimitChangedMidProgram`), so a callback can't change the list under it.
    ///      Every op that runs code reads each listed token's `balanceOf` (about 1,200 to 1,500
    ///      gas per token per op for a plain ERC-20, several times that for a proxied or
    ///      rebasing one; size programs' gas for it), and a token whose `balanceOf`
    ///      can revert (paused, upgraded, self-destructed) blocks all settlement until it is
    ///      cleared. Call it from a constructor, an
    ///      initializer or an admin function that is not `trackState`.
    function set(GasKillerSDK.TokenLimits storage t, address token, uint256 limit, uint256 period) internal {
        require(
            token.code.length != 0 && token != address(this) && limit <= type(uint128).max && period != 0
                && period <= type(uint32).max,
            InvalidTokenRateLimit()
        );
        _requireNoProgram();
        uint256 n = t.count;
        uint256 i = _find(t, token, n);
        uint256 available = limit;
        uint256 updated = block.timestamp;
        if (i == n) {
            require(n < MAX_TOKENS, TooManyRateLimitedTokens());
            t.count = n + 1;
        } else {
            GasKillerSDK.TokenBucket memory b = t.buckets[i];
            (uint256 held, uint256 heldSince) = _refilled(b);
            if (held < available) {
                available = held;
                // The carried-over remainder is time accrued at the old rate, so keep it only
                // while the rate is the same: at a higher one it would credit at once.
                if (limit == b.limit && period == b.period) updated = heldSince;
            }
        }
        t.buckets[i] =
            GasKillerSDK.TokenBucket(token, uint32(period), uint32(updated), uint128(limit), uint128(available));
        emit TokenRateLimitSet(token, limit, period);
    }

    /// @notice Stops limiting `token`. Same rule as `set`: never from a `trackState` function.
    ///         Its budget is dropped: listing it again starts full. To tighten a limit during a
    ///         drain, lower it with `set` instead.
    function clear(GasKillerSDK.TokenLimits storage t, address token) internal {
        _requireNoProgram();
        uint256 n = t.count;
        uint256 i = _find(t, token, n);
        if (i == n) return;
        uint256 last = n - 1;
        if (i != last) t.buckets[i] = t.buckets[last];
        delete t.buckets[last];
        t.count = last;
        emit TokenRateLimitCleared(token);
    }

    /// @notice What `token`'s budget holds now, its limit and its period. All zero for a token
    ///         that isn't limited.
    function allowance(GasKillerSDK.TokenLimits storage t, address token)
        internal
        view
        returns (uint256 available, uint256 limit, uint256 period)
    {
        uint256 i = _find(t, token, t.count);
        if (i == t.count) return (0, 0, 0);
        GasKillerSDK.TokenBucket memory b = t.buckets[i];
        (available,) = _refilled(b);
        return (available, b.limit, b.period);
    }

    /// @notice Whether `token` is limited.
    function isLimited(GasKillerSDK.TokenLimits storage t, address token) internal view returns (bool) {
        uint256 n = t.count;
        return _find(t, token, n) != n;
    }

    // ------------------------------------------------------------------ settlement

    /// @notice Starts a program. Call from `_beforeProgram`.
    function begin() internal {
        assembly ("memory-safe") {
            tstore(_DEPTH, add(tload(_DEPTH), 1))
        }
    }

    /// @notice Call from `_authorizeCall`, before every op that runs code. Reads every listed
    ///         token's balance, charging any decrease since the last reading, and records
    ///         approvals of listed tokens.
    /// @return unrecognized True for a `CALL` to a listed token with a selector other than
    ///         `transfer`, `approve`, `increaseAllowance`, `decreaseAllowance`, or a `transferFrom`
    ///         from or to this contract (or calldata too short to carry its arguments): a
    ///         `transferFrom` between two others moves tokens users approved this contract for,
    ///         which its balance doesn't show. A `transferFrom` into this contract (a deposit)
    ///         raises the last reading by its amount, here and in every program around it, so
    ///         what it brings in offsets no send, even within the op that runs it. The
    ///         amount is taken from the calldata before the call runs, so a token that delivers
    ///         less (a fee on transfer, a `false` return instead of a revert) is charged the
    ///         difference: never too little. A token that reads a special amount, such as
    ///         `type(uint256).max` for "the whole balance", saturates the charge and reverts the
    ///         program; don't list one if programs deposit it that way. **Reject the op when it is true**, unless you
    ///         know what that function does: a token can grant an allowance some other way
    ///         (`increaseApproval`, ERC-777 `authorizeOperator`, `approveAndCall`) that moves
    ///         nothing during the program, so it would never be charged. The drop-ins revert with
    ///         `UnrecognizedTokenCall` unless their `_allowTokenCall` allows it.
    function beforeOp(GasKillerSDK.TokenLimits storage t, StateUpdateType kind, address target, bytes memory data)
        internal
        returns (bool unrecognized)
    {
        uint256 r = _region();
        uint256 head = _tload(r);
        if (head & 1 == 0) head = _snapshot(t, r);
        else if (head > 1) _measure(r, (head >> 1) & 0xff);
        if (kind != StateUpdateType.CALL) return false;
        bytes4 selector = bytes4(data); // zero-padded when shorter than 4 bytes
        // Moves this contract's tokens, measured through the balance: fine on any target, so a
        // transfer skips the lookup below.
        if (data.length >= 4 && selector == _TRANSFER) return false;
        uint256 n = (head >> 1) & 0xff;
        uint256 index;
        while (index < n && _tload(r + 1 + 4 * index) != uint160(target)) ++index;
        if (index == n) return false;
        if (data.length < 0x44) return true;
        // The first argument: `transferFrom`'s owner, or the spender of an allowance call.
        address account;
        assembly ("memory-safe") {
            account := and(mload(add(data, 0x24)), 0xffffffffffffffffffffffffffffffffffffffff)
        }
        if (selector == _TRANSFER_FROM) {
            // From this contract it is measured through the balance.
            if (account == address(this)) return false;
            // From anyone else to anyone else it moves tokens users approved this contract for,
            // which the balance doesn't see, so it is flagged.
            address to;
            uint256 amount;
            if (data.length >= 0x64) {
                assembly ("memory-safe") {
                    to := and(mload(add(data, 0x44)), 0xffffffffffffffffffffffffffffffffffffffff)
                    amount := mload(add(data, 0x64))
                }
            }
            if (to != address(this)) return true;
            // A pull into this contract, the usual deposit: raise the snapshot balance by the
            // amount, in this program and every one around it, so the tokens received can't
            // offset a matching send.
            _raiseSnapshots(index, amount);
            return false;
        }
        // `decreaseAllowance` is recorded like an approval: on a token that subtracts unchecked,
        // or gives the selector another meaning, it could raise the allowance.
        if (selector != _APPROVE && selector != _INCREASE_ALLOWANCE && selector != _DECREASE_ALLOWANCE) return true;
        uint256 current = IERC20(target).allowance(address(this), account);
        // One record per (token, spender), holding the lowest allowance seen before any of its
        // approvals; `endProgram` charges what's left above that. A record per approval would
        // charge an allowance left standing once per approval. Taking the lowest, not the first,
        // counts allowance the spender pulled between approvals as spent (the pull is charged
        // through the balance) rather than as still standing from before the program, so an
        // extra approval can only raise the charge.
        uint256 end = r + _APPROVALS + 3 * (head >> 16);
        uint256 slot = r + _APPROVALS;
        while (slot < end && (_tload(slot) != index || _tload(slot + 1) != uint160(account))) slot += 3;
        if (slot == end) {
            _tstore(slot, index);
            _tstore(slot + 1, uint160(account));
            _tstore(slot + 2, current);
            _tstore(r, head + (1 << 16));
        } else if (current < _tload(slot + 2)) {
            _tstore(slot + 2, current);
        }
    }

    /// @notice Takes the snapshot now, if it isn't taken yet. For a measuring window around one
    ///         of the contract's own functions: `begin`, then `snapshot`, then `endProgram` after
    ///         the function, which charges what it moved out.
    /// @dev The window charges a function's net outflow of each listed token, so a balance a
    ///      program credits with a `STORE` can't be withdrawn faster than the budget allows.
    ///      Approvals the function grants aren't recorded: the contract's own code decides those.
    function snapshot(GasKillerSDK.TokenLimits storage t) internal {
        uint256 r = _region();
        if (_tload(r) & 1 == 0) _snapshot(t, r);
    }

    /// @dev Records `balanceOf(this)` for every listed token in region `r` and returns the
    ///      region's new head.
    function _snapshot(GasKillerSDK.TokenLimits storage t, uint256 r) private returns (uint256 head) {
        uint256 count = t.count;
        for (uint256 i = 0; i < count; ++i) {
            address token = t.buckets[i].token;
            uint256 held = IERC20(token).balanceOf(address(this));
            _tstore(r + 1 + 4 * i, uint160(token));
            _tstore(r + 2 + 4 * i, held);
            _tstore(r + 4 + 4 * i, held);
        }
        head = 1 | (count << 1);
        _tstore(r, head);
    }

    /// @dev Reads the balance of each of the `n` tokens in region `r`, adds any decrease since
    ///      the last reading to its charge, and keeps the balance as the new last reading.
    ///      In assembly, as it runs for every listed token on every op: the Solidity call costs
    ///      several hundred gas more per token. Bubbles a revert, and reverts on short return data,
    ///      as the Solidity call would.
    function _measure(uint256 r, uint256 n) private {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231)) // balanceOf(address)
            mstore(add(ptr, 4), address())
            let end := add(r, add(1, mul(4, n)))
            for { let at := add(r, 1) } lt(at, end) { at := add(at, 4) } {
                if iszero(staticcall(gas(), tload(at), ptr, 0x24, 0x00, 0x20)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
                if lt(returndatasize(), 0x20) { revert(0, 0) }
                let held := mload(0x00)
                let last := tload(add(at, 1))
                if lt(held, last) {
                    let charged := tload(add(at, 2))
                    let sum := add(charged, sub(last, held))
                    // Saturating, as `_add`.
                    if lt(sum, charged) { sum := not(0) }
                    tstore(add(at, 2), sum)
                }
                tstore(add(at, 1), held)
            }
        }
    }

    /// @notice Charges each listed token's decrease since the last reading, without ending the
    ///         program: call it before code that might receive tokens, such as a consumer hook
    ///         after the last op, so what that code receives doesn't offset earlier sends.
    function checkpoint(GasKillerSDK.TokenLimits storage) internal {
        uint256 r = _region();
        uint256 head = _tload(r);
        if (head > 1) _measure(r, (head >> 1) & 0xff);
    }

    /// @notice Ends a program: charges each listed token's outflow (the decreases over each op
    ///         and since the last one), plus allowances left standing, and reverts with
    ///         `TokenRateLimitExceeded` if a budget can't cover it. Call from `_afterProgram`.
    function endProgram(GasKillerSDK.TokenLimits storage t) internal {
        uint256 r = _region();
        uint256 head = _tload(r);
        // `head == 1`: a snapshot of no tokens, so nothing to charge.
        if (head > 1) {
            uint256 n = (head >> 1) & 0xff;
            _measure(r, n);
            // The programs around this one don't charge its net decrease again. Net, not what it
            // is charged: tokens it received and sent on are charged here, and must not hide a
            // send of the program around it in the same op.
            if (r != uint256(_DEPTH) + (1 << 64)) {
                for (uint256 at = r + 1; at < r + 1 + 4 * n; at += 4) {
                    uint256 first = _tload(at + 3);
                    uint256 held = _tload(at + 1);
                    if (held < first) _lowerSnapshots((at - r - 1) / 4, first - held);
                }
            }
            // Allowances left above where they were, charged to their token's charge word.
            uint256 end = r + _APPROVALS + 3 * (head >> 16);
            for (uint256 slot = r + _APPROVALS; slot < end; slot += 3) {
                uint256 at = r + 1 + 4 * _tload(slot);
                address spender = address(uint160(_tload(slot + 1)));
                uint256 left = IERC20(address(uint160(_tload(at)))).allowance(address(this), spender);
                uint256 prior = _tload(slot + 2);
                if (left > prior) _tstore(at + 2, _add(_tload(at + 2), left - prior));
            }
            for (uint256 at = r + 1; at < r + 1 + 4 * n; at += 4) {
                uint256 charge = _tload(at + 2);
                if (charge != 0) {
                    _spend(t, address(uint160(_tload(at))), charge);
                    _tstore(at + 2, 0);
                }
            }
        }
        if (head != 0) _tstore(r, 0);
        assembly ("memory-safe") {
            tstore(_DEPTH, sub(tload(_DEPTH), 1))
        }
    }

    /// @dev Adds `amount` to the first and last readings of token `index` at the running depth
    ///      and at every depth around it. Each has taken its snapshot (the op that started the inner
    ///      program ran code) and lists the same tokens, as the budgets can't change mid-program.
    function _raiseSnapshots(uint256 index, uint256 amount) private {
        uint256 depth;
        assembly ("memory-safe") {
            depth := tload(_DEPTH)
        }
        for (; depth != 0; --depth) {
            uint256 at;
            unchecked {
                at = uint256(_DEPTH) + (depth << 64) + 2 + 4 * index;
            }
            _tstore(at, _add(_tload(at), amount));
            _tstore(at + 2, _add(_tload(at + 2), amount));
        }
    }

    /// @dev Lowers the first and last readings of token `index` at every depth around the running
    ///      one by `amount`, the running program's net decrease, so they don't charge it again.
    ///      Floors at zero, which can only charge them more, never less. A region not yet
    ///      snapshotted is overwritten when it is.
    function _lowerSnapshots(uint256 index, uint256 amount) private {
        uint256 depth;
        assembly ("memory-safe") {
            depth := tload(_DEPTH)
        }
        for (--depth; depth != 0; --depth) {
            uint256 at;
            unchecked {
                at = uint256(_DEPTH) + (depth << 64) + 2 + 4 * index;
            }
            uint256 v = _tload(at);
            _tstore(at, v > amount ? v - amount : 0);
            v = _tload(at + 2);
            _tstore(at + 2, v > amount ? v - amount : 0);
        }
    }

    /// @dev The per-depth snapshots assume the list doesn't change mid-program: `clear` reorders
    ///      it, so a deposit in a nested program would raise the wrong token around it, and a
    ///      callback could hand a running program a fresh budget.
    function _requireNoProgram() private view {
        uint256 depth;
        assembly ("memory-safe") {
            depth := tload(_DEPTH)
        }
        require(depth == 0, TokenRateLimitChangedMidProgram());
    }

    /// @dev Saturating add: an unlimited allowance stays the largest charge.
    function _add(uint256 a, uint256 b) private pure returns (uint256) {
        unchecked {
            uint256 c = a + b;
            return c < a ? type(uint256).max : c;
        }
    }

    // ------------------------------------------------------------------ internals

    /// @dev Spends `amount` from `token`'s budget. Every snapshotted token is still listed, since
    ///      the list can't change mid-program; the `i == n` return is only a guard.
    function _spend(GasKillerSDK.TokenLimits storage t, address token, uint256 amount) private {
        uint256 n = t.count;
        uint256 i = _find(t, token, n);
        if (i == n) return;
        GasKillerSDK.TokenBucket storage s = t.buckets[i];
        GasKillerSDK.TokenBucket memory b = s;
        (uint256 left, uint256 updated) = _refilled(b);
        if (amount > left) revert TokenRateLimitExceeded(token, amount, left);
        s.available = uint128(left - amount);
        s.updated = uint32(updated);
    }

    function _find(GasKillerSDK.TokenLimits storage t, address token, uint256 n) private view returns (uint256 i) {
        for (; i < n; ++i) {
            if (t.buckets[i].token == token) return i;
        }
    }

    /// @dev As `OutgoingRateLimit._refilled`, with 128-bit amounts: the budget and the timestamp
    ///      to store with it, carrying the refill's rounding remainder over to the next spend. A
    ///      128-bit limit times a 32-bit `elapsed` fits in 160 bits.
    function _refilled(GasKillerSDK.TokenBucket memory b) private view returns (uint256 available, uint256 updated) {
        unchecked {
            uint256 now_ = uint32(block.timestamp);
            uint256 elapsed = now_ - uint256(b.updated);
            uint256 limit = b.limit;
            uint256 period = b.period;
            if (elapsed >= period) return (limit, now_);
            uint256 accrued = elapsed * limit;
            available = uint256(b.available) + accrued / period;
            if (available >= limit) return (limit, now_);
            updated = now_ - (accrued % period) / limit;
        }
    }

    /// @dev `_DEPTH + depth << 64`: an add and a shift rather than a hash, since it runs on every
    ///      op. Regions are 2^64 words apart, far more than one program can use. Reverts at depth
    ///      0, whose region would overlap the depth counter: a consumer that skipped `begin` would
    ///      otherwise overwrite it, and `endProgram` would then underflow it.
    function _region() private view returns (uint256 r) {
        uint256 depth;
        assembly ("memory-safe") {
            depth := tload(_DEPTH)
        }
        require(depth != 0, TokenRateLimitNotBegun());
        unchecked {
            r = uint256(_DEPTH) + (depth << 64);
        }
    }

    function _tload(uint256 slot) private view returns (uint256 v) {
        assembly ("memory-safe") {
            v := tload(slot)
        }
    }

    function _tstore(uint256 slot, uint256 v) private {
        assembly ("memory-safe") {
            tstore(slot, v)
        }
    }
}

// src/GasKillerNestedSDK.sol

/// @title GasKillerNestedSDK
/// @notice `GasKillerSDK` plus nested settlement. Inherit this instead of `GasKillerSDK` in
///         every contract that roots a tree or applies a frame of one.
/// @dev Nested settlement (`IGasKillerNested`) extends settlement down a client's call stack:
///      one quorum signature over a Merkle root covers a frame per SDK-enabled contract, the
///      root contract settles through `verifyAndUpdateTree`, and each callee applies its own
///      frame through `applyNested`. Nested settlement needs the registry to implement
///      `ISchnorrApprovalRegistry`; `verifyAndUpdate` and `verifyAndUpdateBatch` do not.
abstract contract GasKillerNestedSDK is GasKillerSDK, IGasKillerNested {
    /// @notice Settle a nested tree whose root frame belongs to this contract.
    /// @dev The registry checks the signature and the signed expiry once and caches the
    ///      approval for the rest of the transaction; every callee frame reads that approval
    ///      instead of re-verifying. A tree always carries an expiry leaf, so its root can never
    ///      equal a single-transition digest and the two settlement paths cannot replay each
    ///      other's signatures. The root leaf binds `msg.value` exactly as `verifyAndUpdate`'s
    ///      digest does, so the tree settles only with the value it was analyzed with; value
    ///      moved by `NESTED` ops comes out of this contract's balance just as a `CALL` op's does.
    function verifyAndUpdateTree(TreeSubmission calldata submission) external payable {
        _enterExclusive(submission.root);
        _settleRoot(submission);
        _exitTransition(bytes32(0));
    }

    /// @notice Apply this contract's frame of an approved tree.
    /// @dev Contract, caller, value and transition index are taken from the call itself and
    ///      hashed into the leaf, so a frame applied by anyone but its signed parent, with any
    ///      other value, or out of order fails the leaf check. The parent must also report this
    ///      leaf as its pending child, which it does only while executing the `NESTED` op that
    ///      names it; without that, a parent that forwards arbitrary calls could be made to
    ///      apply the frame outside its tree.
    function applyNested(bytes32 root, bytes32 expectedLeaf, bytes calldata witness) external payable returns (bytes4) {
        (bool approved, uint256 refBlock) = _approvalRegistry().approvedRefBlock(root);
        require(approved, NotApproved(root));
        require(refBlock + _getBlockStaleMeasure() >= block.number, StaleBlockNumber());
        bytes32 previous = _enterNested(root);
        _applyFrame(root, expectedLeaf, witness);
        _exitTransition(previous);
        return IGasKillerNested.applyNested.selector;
    }

    /// @inheritdoc IGasKillerNested
    function pendingChild() external view returns (bytes32) {
        return StateChangeHandlerLib._pendingChild();
    }

    /// @notice Query if a contract implements an interface
    /// @dev Adds the `IGasKillerNested` extension, which the router probes on every frame
    ///      contract of a tree; a root that does not report it settles flat.
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        if (interfaceId == type(IGasKillerNested).interfaceId) return _registrySupportsNesting();
        return super.supportsInterface(interfaceId);
    }

    function _settleRoot(TreeSubmission calldata submission) private trackState {
        require(submission.inputsHash != bytes32(0), MissingInputsHash());
        uint256 refBlock = submission.sig.refBlock;
        require(refBlock < block.number, FutureBlockNumber());
        require(refBlock + _getBlockStaleMeasure() >= block.number, StaleBlockNumber());
        require(submission.transitionIndex + 1 == stateTransitionCount(), InvalidTransitionIndex());

        bytes32 leaf = NestedFrames.rootLeaf(
            submission.transitionIndex,
            address(this),
            submission.targetFunction,
            submission.inputsHash,
            submission.storageUpdates,
            msg.value
        );
        require(NestedFrames.isMemberCalldata(submission.proof, submission.root, leaf), NotTreeMember(leaf));

        _approvalRegistry()
            .verifyAndApprove(
                submission.root, address(this), submission.expiryBlock, submission.expiryProof, submission.sig
            );
        _runProgram(submission.storageUpdates, NestedContext(submission.root, submission.children, 0));
    }

    function _applyFrame(bytes32 root, bytes32 expectedLeaf, bytes calldata encodedWitness) private trackState {
        NestedFrames.Witness memory witness = NestedFrames.decodeWitness(encodedWitness);
        bytes32 leaf = NestedFrames.nestedLeaf(
            address(this),
            stateTransitionCount() - 1,
            msg.sender,
            msg.value,
            witness.calldataHash,
            witness.storageUpdates
        );
        require(leaf == expectedLeaf, LeafMismatch(expectedLeaf, leaf));
        require(IGasKillerNested(msg.sender).pendingChild() == leaf, NotPendingChild(msg.sender, leaf));
        require(NestedFrames.isMember(witness.proof, root, leaf), NotTreeMember(leaf));
        _runProgram(witness.storageUpdates, NestedContext(root, witness.children, 0));
    }

    /// @dev Builds the range list for each frame, including a contract's repeat frames in a cycle,
    ///      which are separate calls. Building it is cheaper than caching it in transient storage
    ///      across them: about 670 gas with no consumer ranges and 2,170 with four, against
    ///      1,000 and 2,940 just to read the cached words back.
    function _runProgram(bytes memory storageUpdates, NestedContext memory ctx) private {
        (StateUpdateType[] memory types, bytes[] memory args) = abi.decode(storageUpdates, (StateUpdateType[], bytes[]));
        _beforeProgram();
        CallPolicy memory policy = _callPolicy();
        if (_unsafeDisableStorageGuard()) StateChangeHandlerLib._runStateUpdatesUnguarded(types, args, policy, ctx);
        else StateChangeHandlerLib._runStateUpdatesPrevalidated(types, args, _settlementRanges(), policy, ctx);
        _afterProgram();
    }

    /// @dev Nested settlement reverts against a registry without `ISchnorrApprovalRegistry`, and
    ///      the router plans trees from the nested ID alone, so the ID follows the registry. The
    ///      unchecked probe returns false for a registry without ERC-165 rather than reverting.
    function _registrySupportsNesting() private view returns (bool) {
        return ERC165Checker.supportsERC165InterfaceUnchecked(
            address(_schnorrRegistry()), type(ISchnorrApprovalRegistry).interfaceId
        );
    }

    function _approvalRegistry() private view returns (ISchnorrApprovalRegistry) {
        return ISchnorrApprovalRegistry(address(_schnorrRegistry()));
    }
}

// src/extensions/GasKillerOutgoingRateLimit.sol

/// @title GasKillerOutgoingRateLimit
/// @notice `GasKillerSDK` with a rate limit on the ETH signed programs send: at most `limit` wei
///         per `period`, refilling continuously (see `OutgoingRateLimit`). Inherit it instead of
///         `GasKillerSDK`; for per-token limits too, inherit `GasKillerTokenRateLimit`.
/// @dev **Write your call policy in `_authorizeLimitedCall`, not `_authorizeCall`.** This contract
///      finalizes `_authorizeCall`, so the limit is spent whatever an override does: an override
///      that left out `super` would otherwise switch the limit off without any error. Trying to
///      override `_authorizeCall` is a compile error.
///      `_maxOutgoingValue` still caps each program on its own. To combine it with the call
///      allow-list, inherit this contract and run `CallAllowList.check` from
///      `_authorizeLimitedCall` (see `GasKillerCallAllowList`); don't inherit both.
abstract contract GasKillerOutgoingRateLimit is GasKillerSDK {
    /// @param limit Most wei signed programs may send in one `period`; zero sends none.
    /// @param period Seconds over which the full `limit` refills.
    /// @dev Sets the budget in the deploying contract's own storage. **Behind a proxy that is the
    ///      implementation, not the proxy**: pass `(0, 0)`, which sets nothing, and call
    ///      `_setOutgoingRateLimit` from the initializer, or the proxy's budget stays empty and
    ///      every op that sends value reverts.
    constructor(uint256 limit, uint256 period) {
        if (limit != 0 || period != 0) OutgoingRateLimit.set(_outgoingBucket(), limit, period);
    }

    /// @notice The budget: wei signed programs may send now, the limit and the period.
    function gasKillerOutgoingAllowance() external view returns (uint256 available, uint256 limit, uint256 period) {
        return OutgoingRateLimit.allowance(_outgoingBucket());
    }

    /// @dev See `OutgoingRateLimit.set`: never from a `trackState` function.
    function _setOutgoingRateLimit(uint256 limit, uint256 period) internal {
        OutgoingRateLimit.set(_outgoingBucket(), limit, period);
    }

    /// @notice Override, in place of `_authorizeCall`, to reject ops; the arguments and rules
    ///         are `_authorizeCall`'s, including that `data` must not be written. Runs before
    ///         the op is charged to the limit. Allows everything by default.
    function _authorizeLimitedCall(
        uint256 index,
        StateUpdateType kind,
        address target,
        uint256 value,
        bytes memory data
    ) internal virtual {}

    /// @dev For `GasKillerTokenRateLimit`, which adds its own per-op step here. Runs before
    ///      `_authorizeLimitedCall`, so the token reading isn't offset by tokens consumer code
    ///      receives there. Not meant for consumers: put policy in `_authorizeLimitedCall`.
    function _rateLimitOp(uint256 index, StateUpdateType kind, address target, bytes memory data) internal virtual {}

    /// @notice Wrap each of this contract's own functions that can pay out ETH (or, in the token
    ///         drop-in, a listed token) in this modifier. What the function sends out, net of what
    ///         it receives, spends from the same budget as signed programs.
    /// @dev Signed programs are limited by their ops, but a malicious quorum can also `STORE`
    ///      itself a balance in this contract's state and withdraw it through an ordinary
    ///      `withdraw()` later. Limiting the payout functions too bounds that route: honest
    ///      withdrawals then share the budget, so size `limit` for normal traffic. Measured by
    ///      balance, so every route out of the function counts, including callbacks. The call's
    ///      `msg.value` is in the balance before the function runs, so it doesn't offset what the
    ///      function sends. Windows that nest, directly or through a callback, each charge their own
    ///      outflow, and the window around one charges only what it sent beyond that. Reverts with
    ///      `OutgoingRateLimit.NativeOutflowRateLimitExceeded` (or
    ///      `TokenRateLimit.TokenRateLimitExceeded`) after the function, rolling it back. In the
    ///      token drop-in the function runs as a program does, so it can't set or clear token
    ///      limits (`TokenRateLimit.TokenRateLimitChangedMidProgram`), and every window reads
    ///      `balanceOf` on every listed token: one whose `balanceOf` reverts blocks every
    ///      limited function, ETH-only payouts included, until it is cleared.
    ///
    ///      **Never on a `trackState` function.** The window writes the budget, which is protected
    ///      storage, so a program carrying that write can never settle (`ProtectedSlotWrite`), as
    ///      with the config setters. Limit the plain functions that pay out.
    ///
    ///      **Net, so inflows hide payouts.** Anything the contract receives during the window
    ///      offsets what it sends: ETH or tokens a third party pays in (rewards a public
    ///      `harvest()` or claim sends here, a repayment, a protocol's payout) and tokens this
    ///      contract pulls with `transferFrom`. If the recipient's callback (an ETH `receive`, an
    ///      ERC-777 or ERC-1155 hook) can trigger such an inflow, a credited balance can leave
    ///      uncharged, covered by funds that belonged to others. Keep such inflows out of reach
    ///      of the window, or pay out without a callback that can reach them (a pull pattern).
    ///      Signed programs are charged per op instead; a native function has no ops to split.
    modifier limitsOutflow() {
        (uint256 ethBaseline, uint256 ethCharged) = OutgoingRateLimit.beginNative();
        _beginTokenOutflow();
        _;
        _endTokenOutflow();
        OutgoingRateLimit.endNative(_outgoingBucket(), ethBaseline, ethCharged);
    }

    /// @dev For `GasKillerTokenRateLimit`, which opens and closes its token window here, inside
    ///      the ETH one. Not meant for consumers: the modifier itself can't be overridden, so the
    ///      ETH charge can't be dropped by an override that forgets `super`.
    function _beginTokenOutflow() internal virtual {}

    /// @dev As `_beginTokenOutflow`: closes the token window and charges it.
    function _endTokenOutflow() internal virtual {}

    /// @dev Final: see the contract's notes.
    function _authorizeCall(uint256 index, StateUpdateType kind, address target, uint256 value, bytes memory data)
        internal
        override
    {
        super._authorizeCall(index, kind, target, value, data);
        _rateLimitOp(index, kind, target, data);
        _authorizeLimitedCall(index, kind, target, value, data);
        OutgoingRateLimit.spend(_outgoingBucket(), index, target, value);
    }
}

/// @title GasKillerNestedOutgoingRateLimit
/// @notice `GasKillerOutgoingRateLimit` for nested settlement: inherit it instead of
///         `GasKillerNestedSDK`. Value a `NESTED` op forwards spends this contract's budget; a
///         callee with its own limit spends its own. As there, write the call policy in
///         `_authorizeLimitedCall`.
abstract contract GasKillerNestedOutgoingRateLimit is GasKillerNestedSDK {
    /// @param limit Most wei signed programs may send in one `period`; zero sends none.
    /// @param period Seconds over which the full `limit` refills.
    /// @dev Behind a proxy, pass `(0, 0)` and call `_setOutgoingRateLimit` from the
    ///      initializer, as for `GasKillerOutgoingRateLimit`.
    constructor(uint256 limit, uint256 period) {
        if (limit != 0 || period != 0) OutgoingRateLimit.set(_outgoingBucket(), limit, period);
    }

    /// @notice The budget: wei signed programs may send now, the limit and the period.
    function gasKillerOutgoingAllowance() external view returns (uint256 available, uint256 limit, uint256 period) {
        return OutgoingRateLimit.allowance(_outgoingBucket());
    }

    /// @dev See `OutgoingRateLimit.set`: never from a `trackState` function.
    function _setOutgoingRateLimit(uint256 limit, uint256 period) internal {
        OutgoingRateLimit.set(_outgoingBucket(), limit, period);
    }

    /// @notice As `GasKillerOutgoingRateLimit._authorizeLimitedCall`.
    function _authorizeLimitedCall(
        uint256 index,
        StateUpdateType kind,
        address target,
        uint256 value,
        bytes memory data
    ) internal virtual {}

    /// @dev As `GasKillerOutgoingRateLimit._rateLimitOp`.
    function _rateLimitOp(uint256 index, StateUpdateType kind, address target, bytes memory data) internal virtual {}

    /// @notice Wrap each of this contract's own functions that can pay out ETH (or, in the token
    ///         drop-in, a listed token) in this modifier. What the function sends out, net of what
    ///         it receives, spends from the same budget as signed programs.
    /// @dev Signed programs are limited by their ops, but a malicious quorum can also `STORE`
    ///      itself a balance in this contract's state and withdraw it through an ordinary
    ///      `withdraw()` later. Limiting the payout functions too bounds that route: honest
    ///      withdrawals then share the budget, so size `limit` for normal traffic. Measured by
    ///      balance, so every route out of the function counts, including callbacks. The call's
    ///      `msg.value` is in the balance before the function runs, so it doesn't offset what the
    ///      function sends. Windows that nest, directly or through a callback, each charge their own
    ///      outflow, and the window around one charges only what it sent beyond that. Reverts with
    ///      `OutgoingRateLimit.NativeOutflowRateLimitExceeded` (or
    ///      `TokenRateLimit.TokenRateLimitExceeded`) after the function, rolling it back. In the
    ///      token drop-in the function runs as a program does, so it can't set or clear token
    ///      limits (`TokenRateLimit.TokenRateLimitChangedMidProgram`), and every window reads
    ///      `balanceOf` on every listed token: one whose `balanceOf` reverts blocks every
    ///      limited function, ETH-only payouts included, until it is cleared.
    ///
    ///      **Never on a `trackState` function.** The window writes the budget, which is protected
    ///      storage, so a program carrying that write can never settle (`ProtectedSlotWrite`), as
    ///      with the config setters. Limit the plain functions that pay out.
    ///
    ///      **Net, so inflows hide payouts.** Anything the contract receives during the window
    ///      offsets what it sends: ETH or tokens a third party pays in (rewards a public
    ///      `harvest()` or claim sends here, a repayment, a protocol's payout) and tokens this
    ///      contract pulls with `transferFrom`. If the recipient's callback (an ETH `receive`, an
    ///      ERC-777 or ERC-1155 hook) can trigger such an inflow, a credited balance can leave
    ///      uncharged, covered by funds that belonged to others. Keep such inflows out of reach
    ///      of the window, or pay out without a callback that can reach them (a pull pattern).
    ///      Signed programs are charged per op instead; a native function has no ops to split.
    modifier limitsOutflow() {
        (uint256 ethBaseline, uint256 ethCharged) = OutgoingRateLimit.beginNative();
        _beginTokenOutflow();
        _;
        _endTokenOutflow();
        OutgoingRateLimit.endNative(_outgoingBucket(), ethBaseline, ethCharged);
    }

    /// @dev For `GasKillerTokenRateLimit`, which opens and closes its token window here, inside
    ///      the ETH one. Not meant for consumers: the modifier itself can't be overridden, so the
    ///      ETH charge can't be dropped by an override that forgets `super`.
    function _beginTokenOutflow() internal virtual {}

    /// @dev As `_beginTokenOutflow`: closes the token window and charges it.
    function _endTokenOutflow() internal virtual {}

    /// @dev Final, as in `GasKillerOutgoingRateLimit`.
    function _authorizeCall(uint256 index, StateUpdateType kind, address target, uint256 value, bytes memory data)
        internal
        override
    {
        super._authorizeCall(index, kind, target, value, data);
        _rateLimitOp(index, kind, target, data);
        _authorizeLimitedCall(index, kind, target, value, data);
        OutgoingRateLimit.spend(_outgoingBucket(), index, target, value);
    }
}

// src/extensions/GasKillerTokenRateLimit.sol

/// @title GasKillerTokenRateLimit
/// @notice `GasKillerOutgoingRateLimit` plus per-token limits: for each ERC-20 listed with
///         `_setTokenRateLimit`, signed programs may move out at most its limit per its period
///         (see `TokenRateLimit` for what is measured). Inherit it instead of `GasKillerSDK`. To
///         limit tokens only, pass `type(uint96).max` as the ETH limit.
/// @dev Separate from `GasKillerOutgoingRateLimit` so that a contract limiting only ETH doesn't
///      pay for the token bookkeeping.
///
///      The program hooks are finalized, like `_authorizeCall`, so no override can skip the
///      bookkeeping: write the call policy in `_authorizeLimitedCall`, and program hooks in
///      `_beforeLimitedProgram` and `_afterLimitedProgram`.
///
///      A signed `CALL` to a listed token is rejected with `TokenRateLimit.UnrecognizedTokenCall`
///      unless it is `transfer`, `approve`, `increaseAllowance`, `decreaseAllowance` or a
///      `transferFrom` from or to this contract, or `_allowTokenCall` allows it: any other
///      function could grant an allowance the limit doesn't see, and a `transferFrom` between two
///      others moves tokens users approved this contract for, which its balance doesn't show.
abstract contract GasKillerTokenRateLimit is GasKillerOutgoingRateLimit {
    /// @param ethLimit Most wei signed programs may send in one `ethPeriod`.
    /// @param ethPeriod Seconds over which the full `ethLimit` refills.
    /// @dev Behind a proxy, pass `(0, 0)` and set the ETH limit and the token limits from the
    ///      initializer (see `GasKillerOutgoingRateLimit`'s constructor).
    constructor(uint256 ethLimit, uint256 ethPeriod) GasKillerOutgoingRateLimit(ethLimit, ethPeriod) {}

    /// @notice The budget for `token`: what signed programs may move out now, the limit and the
    ///         period. All zero for a token that isn't limited.
    function gasKillerTokenAllowance(address token)
        external
        view
        returns (uint256 available, uint256 limit, uint256 period)
    {
        return TokenRateLimit.allowance(_tokenLimits(), token);
    }

    /// @dev Limits `token` to `limit` per `period` (see `TokenRateLimit.set`): never from a
    ///      `trackState` function. At most `TokenRateLimit.MAX_TOKENS` tokens.
    function _setTokenRateLimit(address token, uint256 limit, uint256 period) internal {
        TokenRateLimit.set(_tokenLimits(), token, limit, period);
    }

    /// @dev Stops limiting `token`. Same rule: never from a `trackState` function.
    function _clearTokenRateLimit(address token) internal {
        TokenRateLimit.clear(_tokenLimits(), token);
    }

    /// @notice Override to let signed programs make a call the limit doesn't recognize to the
    ///         listed `token`: `selector` is `data`'s first four bytes, zero when it is shorter.
    ///         Rejects all by default. Allow only calls that can't grant an allowance or otherwise
    ///         let tokens leave later: what they move during the program is charged through the
    ///         balance, but what they authorize for afterwards is not. Check `data`'s arguments
    ///         where the selector alone isn't enough.
    function _allowTokenCall(address token, bytes4 selector, bytes memory data) internal view virtual returns (bool) {}

    /// @notice Override, in place of `_beforeProgram`, to act right before a signed program runs.
    ///         The program has begun, so token limits can't be set or cleared here.
    function _beforeLimitedProgram() internal virtual {}

    /// @notice Override, in place of `_afterProgram`, to act right after a signed program ran;
    ///         revert to reject it. Runs before the program's tokens are charged, so token limits
    ///         can't be set or cleared here either.
    function _afterLimitedProgram() internal virtual {}

    /// @dev Final, so a consumer can't drop the token charge from `limitsOutflow`.
    function _beginTokenOutflow() internal override {
        TokenRateLimit.begin();
        TokenRateLimit.snapshot(_tokenLimits());
    }

    /// @dev Final, as `_beginTokenOutflow`.
    function _endTokenOutflow() internal override {
        TokenRateLimit.endProgram(_tokenLimits());
    }

    function _beforeProgram() internal override {
        super._beforeProgram();
        TokenRateLimit.begin();
        _beforeLimitedProgram();
    }

    function _rateLimitOp(uint256 index, StateUpdateType kind, address target, bytes memory data) internal override {
        if (TokenRateLimit.beforeOp(_tokenLimits(), kind, target, data)) {
            bytes4 selector = bytes4(data);
            require(
                _allowTokenCall(target, selector, data), TokenRateLimit.UnrecognizedTokenCall(index, target, selector)
            );
        }
    }

    function _afterProgram() internal override {
        // Read first, so tokens the hook receives don't offset what the program sent.
        TokenRateLimit.checkpoint(_tokenLimits());
        _afterLimitedProgram();
        TokenRateLimit.endProgram(_tokenLimits());
        super._afterProgram();
    }
}

/// @title GasKillerNestedTokenRateLimit
/// @notice `GasKillerTokenRateLimit` for nested settlement: inherit it instead of
///         `GasKillerNestedSDK`. The same hooks and rules apply.
abstract contract GasKillerNestedTokenRateLimit is GasKillerNestedOutgoingRateLimit {
    /// @param ethLimit Most wei signed programs may send in one `ethPeriod`.
    /// @param ethPeriod Seconds over which the full `ethLimit` refills.
    /// @dev Behind a proxy, pass `(0, 0)` and set the limits from the initializer, as for
    ///      `GasKillerTokenRateLimit`.
    constructor(uint256 ethLimit, uint256 ethPeriod) GasKillerNestedOutgoingRateLimit(ethLimit, ethPeriod) {}

    /// @notice The budget for `token`: what signed programs may move out now, the limit and the
    ///         period. All zero for a token that isn't limited.
    function gasKillerTokenAllowance(address token)
        external
        view
        returns (uint256 available, uint256 limit, uint256 period)
    {
        return TokenRateLimit.allowance(_tokenLimits(), token);
    }

    /// @dev Limits `token` to `limit` per `period` (see `TokenRateLimit.set`): never from a
    ///      `trackState` function. At most `TokenRateLimit.MAX_TOKENS` tokens.
    function _setTokenRateLimit(address token, uint256 limit, uint256 period) internal {
        TokenRateLimit.set(_tokenLimits(), token, limit, period);
    }

    /// @dev Stops limiting `token`. Same rule: never from a `trackState` function.
    function _clearTokenRateLimit(address token) internal {
        TokenRateLimit.clear(_tokenLimits(), token);
    }

    /// @notice As `GasKillerTokenRateLimit._allowTokenCall`.
    function _allowTokenCall(address token, bytes4 selector, bytes memory data) internal view virtual returns (bool) {}

    /// @notice As `GasKillerTokenRateLimit._beforeLimitedProgram`.
    function _beforeLimitedProgram() internal virtual {}

    /// @notice As `GasKillerTokenRateLimit._afterLimitedProgram`.
    function _afterLimitedProgram() internal virtual {}

    /// @dev Final, so a consumer can't drop the token charge from `limitsOutflow`.
    function _beginTokenOutflow() internal override {
        TokenRateLimit.begin();
        TokenRateLimit.snapshot(_tokenLimits());
    }

    /// @dev Final, as `_beginTokenOutflow`.
    function _endTokenOutflow() internal override {
        TokenRateLimit.endProgram(_tokenLimits());
    }

    function _beforeProgram() internal override {
        super._beforeProgram();
        TokenRateLimit.begin();
        _beforeLimitedProgram();
    }

    function _rateLimitOp(uint256 index, StateUpdateType kind, address target, bytes memory data) internal override {
        if (TokenRateLimit.beforeOp(_tokenLimits(), kind, target, data)) {
            bytes4 selector = bytes4(data);
            require(
                _allowTokenCall(target, selector, data), TokenRateLimit.UnrecognizedTokenCall(index, target, selector)
            );
        }
    }

    function _afterProgram() internal override {
        // Read first, so tokens the hook receives don't offset what the program sent.
        TokenRateLimit.checkpoint(_tokenLimits());
        _afterLimitedProgram();
        TokenRateLimit.endProgram(_tokenLimits());
        super._afterProgram();
    }
}
