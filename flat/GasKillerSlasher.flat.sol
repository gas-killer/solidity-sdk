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

// src/slashing/ISlashPenalty.sol

/// @title ISlashPenalty
/// @notice Optional economic penalty `GasKillerSlasher` applies after the registry has ejected
///         and barred the guilty operators. The MVP ships with none: a slash removes operators
///         from the set and takes no funds. A bond vault or a restaking adapter (for example one
///         calling EigenLayer's `AllocationManager.slashOperator`) plugs in here without touching
///         the evidence checks.
interface ISlashPenalty {
    /// @param operators the operator identities proven to have signed `digest`.
    /// @param digest    the fraudulent digest they signed.
    function onSlash(address[] calldata operators, bytes32 digest) external;
}

// src/libraries/SchnorrVerify.sol

/// @title SchnorrVerify
/// @notice Constant-gas verification of an aggregate secp256k1 Schnorr signature using the
///         audited Chronicle/MakerDAO "Scribe" `ecrecover` trick — the EVM performs **one**
///         `ecrecover` and no elliptic-curve scalar multiplication.
/// @dev The signing/verification convention is fixed and must match the Rust signer
///      (`common/src/schnorr`) byte-for-byte:
///
///        e = keccak256(Xx ‖ Xparity ‖ message ‖ Raddr) mod n      (Xparity a single 0/1 byte)
///        s = k − e·x (mod n)   ⇒   R = s·G + e·X
///        verify: ecrecover(−s·Xx mod n, 27+Xparity, Xx, e·Xx mod n) == Raddr
library SchnorrVerify {
    /// secp256k1 group order `n`.
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    /// @notice Verifies `sig = (s, Raddr)` over `message` against the aggregate key
    ///         `(Xx, Xparity)`.
    /// @param Xx        x-coordinate of the aggregate public key `X` (must be `< n`).
    /// @param Xparity   y-parity of `X`: `0` if even, `1` if odd.
    /// @param message   the 32-byte signed message (the task digest).
    /// @param s         the aggregate response scalar (`0 < s < n`).
    /// @param Raddr     `address(R)` — the nonce point's Ethereum address (non-zero).
    /// @return ok       true iff the signature is valid.
    function verify(uint256 Xx, uint8 Xparity, bytes32 message, uint256 s, address Raddr)
        internal
        pure
        returns (bool ok)
    {
        // Scribe validity domain: Xx a usable `r` (< n and non-zero), canonical s, real R,
        // and a defined parity bit.
        if (Xx == 0 || Xx >= N) return false;
        if (s == 0 || s >= N) return false;
        if (Raddr == address(0)) return false;
        if (Xparity > 1) return false;

        uint256 e = uint256(keccak256(abi.encodePacked(Xx, Xparity, message, Raddr))) % N;
        if (e == 0) return false;

        // h = −s·Xx (mod n) ; sp = e·Xx (mod n). Both non-zero because s,e,Xx ∈ (0,n), n prime.
        uint256 sXx = mulmod(s, Xx, N);
        if (sXx == 0) return false;
        bytes32 h = bytes32(N - sXx);
        bytes32 sp = bytes32(mulmod(e, Xx, N));

        address recovered = ecrecover(h, Xparity == 0 ? 27 : 28, bytes32(Xx), sp);
        return recovered != address(0) && recovered == Raddr;
    }
}

// src/libraries/Secp256k1.sol

/// @title Secp256k1
/// @notice Minimal affine secp256k1 point arithmetic over the base field, used by
///         `SchnorrStakeRegistry` to maintain the aggregate operator public key and to
///         subtract non-signers from it. The identity (point at infinity) is represented
///         as `(0, 0)`.
/// @dev Signature *verification* does not use this library — that goes through the
///      `ecrecover` trick in `SchnorrVerify`. Point math is only needed for aggregation
///      (register/deregister) and per-non-signer subtraction at verify time (zero cost at
///      full participation). Modular inversion uses the `modexp` (0x05) precompile.
library Secp256k1 {
    /// secp256k1 base field prime `p`.
    uint256 internal constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    /// secp256k1 curve constant `b` (a = 0).
    uint256 internal constant B = 7;

    error NotOnCurve();

    /// @notice `y² == x³ + 7 (mod p)` with `0 < x,y < p`.
    function isOnCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 || y == 0 || x >= P || y >= P) return false;
        uint256 lhs = mulmod(y, y, P);
        uint256 rhs = addmod(mulmod(mulmod(x, x, P), x, P), B, P);
        return lhs == rhs;
    }

    /// @notice The negation `-P = (x, p - y)` (identity maps to identity).
    function negate(uint256 x, uint256 y) internal pure returns (uint256, uint256) {
        if (x == 0 && y == 0) return (0, 0);
        return (x, P - y);
    }

    /// @notice Affine point addition `(x1,y1) + (x2,y2)`, handling identities, doubling and
    ///         the `P + (-P) = O` case.
    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2) internal view returns (uint256 x3, uint256 y3) {
        if (x1 == 0 && y1 == 0) return (x2, y2);
        if (x2 == 0 && y2 == 0) return (x1, y1);

        uint256 lambda;
        if (x1 == x2) {
            // Same x: either doubling (y1 == y2) or inverse (y1 == p - y2 → identity).
            if (addmod(y1, y2, P) == 0) return (0, 0);
            // lambda = 3·x1² / (2·y1)
            uint256 num = mulmod(3, mulmod(x1, x1, P), P);
            uint256 den = mulmod(2, y1, P);
            lambda = mulmod(num, _inv(den), P);
        } else {
            // lambda = (y2 - y1) / (x2 - x1)
            uint256 num = _sub(y2, y1);
            uint256 den = _sub(x2, x1);
            lambda = mulmod(num, _inv(den), P);
        }
        // x3 = lambda² - x1 - x2
        x3 = _sub(_sub(mulmod(lambda, lambda, P), x1), x2);
        // y3 = lambda·(x1 - x3) - y1
        y3 = _sub(mulmod(lambda, _sub(x1, x3), P), y1);
    }

    /// @notice Point subtraction `(x1,y1) - (x2,y2)`.
    function sub(uint256 x1, uint256 y1, uint256 x2, uint256 y2) internal view returns (uint256, uint256) {
        (uint256 nx, uint256 ny) = negate(x2, y2);
        return add(x1, y1, nx, ny);
    }

    /// @notice `(a - b) mod p` for `a, b < p`.
    function _sub(uint256 a, uint256 b) private pure returns (uint256) {
        return addmod(a, P - b, P);
    }

    /// @notice Modular inverse `a^(p-2) mod p` via the `modexp` precompile (0x05).
    function _inv(uint256 a) private view returns (uint256 result) {
        uint256 p = P;
        uint256 expo = P - 2;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x20) // len(base)
            mstore(add(ptr, 0x20), 0x20) // len(exp)
            mstore(add(ptr, 0x40), 0x20) // len(mod)
            mstore(add(ptr, 0x60), a)
            mstore(add(ptr, 0x80), expo)
            mstore(add(ptr, 0xa0), p)
            if iszero(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)) { revert(0, 0) }
            result := mload(ptr)
        }
    }
}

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
///      Settlement treats `inputsHash` as opaque: nothing about it is checked on-chain until a
///      slashing authority presents its preimage.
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

// src/slashing/GasKillerSlasher.sol

/// @notice A signed single-transition digest, its signature, and the inputs it committed to.
/// @param target            the consumer contract the digest names.
/// @param transitionIndex   the transition index the digest names.
/// @param targetFunction    the selector the digest names.
/// @param storageUpdates    the signed program.
/// @param value             the `msg.value` the digest binds (zero for the five-field encoding).
/// @param caller            `msg.sender` the call was traced with.
/// @param anchorBlockNumber block whose state the call was traced against.
/// @param anchorBlockHash   hash of that block.
/// @param callData          full calldata of the traced call, selector included.
/// @param s                 aggregate Schnorr response scalar.
/// @param Raddr             aggregate nonce address `address(R)`.
/// @param nonSigners        operators in the set at `refBlock` that did not sign, ascending.
/// @param refBlock          the reference block the signature was assembled against.
struct SlashEvidence {
    address target;
    uint256 transitionIndex;
    bytes4 targetFunction;
    bytes storageUpdates;
    uint256 value;
    address caller;
    uint256 anchorBlockNumber;
    bytes32 anchorBlockHash;
    bytes callData;
    uint256 s;
    address Raddr;
    address[] nonSigners;
    uint256 refBlock;
}

/// @title GasKillerSlasher
/// @notice Slashes the operators who signed a fraudulent Gas Killer transition.
///
/// @dev **Trust model (MVP).** Whether a transition is fraudulent is decided off-chain: the
///      slashing `authority` (a multisig) re-executes the committed inputs (`caller`, anchor block,
///      `callData`) and finds that they do not produce the signed `storageUpdates`. This contract
///      does not re-execute anything. What it proves on-chain is *who signed exactly this*:
///
///      1. The digest is rebuilt from the evidence with `TransitionDigest`, so the inputs preimage
///         published in the `Slashed` event is the one the quorum committed to.
///      2. `accused ∪ nonSigners` must be exactly the operator set at `refBlock`: the lists are
///         strictly ascending and disjoint, and their keys sum to the registry's checkpointed
///         `X_all` at `refBlock`. Proof of possession at registration rules out keys built to
///         cancel each other, so a matching sum means matching sets.
///      3. The signature must verify against `Σ accused`, the aggregate of the signers.
///
///      So the authority can only slash operators whose key is in a valid signature over the
///      digest it presents; it cannot name an operator who did not sign. It is trusted only on
///      the question of fraud. No threshold is checked: signing a fraudulent digest is the
///      offense, whether or not it ever settled.
///
///      Scope: single-transition digests (`verifyAndUpdate`, `verifyAndUpdateBatch` items and the
///      root frame's leaf). A nested tree signs a Merkle root rather than a leaf, which this does
///      not yet accept. The digest binds `block.chainid`, so the slasher, its registry and the
///      target must be on the same chain.
contract GasKillerSlasher {
    ISchnorrSlashingRegistry public immutable registry;

    /// @notice The account allowed to slash, and to change the authority and the penalty.
    address public authority;
    /// @notice Optional economic penalty applied after the registry ejects the operators.
    ISlashPenalty public penalty;
    /// @notice Digests already slashed.
    mapping(bytes32 => bool) public slashedDigest;

    error NotAuthority();
    error ZeroAddress();
    error NoAccused();
    error NotSortedOrOverlapping(address operator);
    error SignerSetMismatch();
    error InvalidSignature();
    error AlreadySlashed(bytes32 digest);

    event AuthorityChanged(address indexed authority);
    event PenaltyChanged(address indexed penalty);
    /// @notice The evidence a slash rests on. `inputsHash`'s preimage — caller, anchor block and
    ///         calldata — is in the transaction's calldata, so anyone can re-execute it.
    event Slashed(
        bytes32 indexed digest,
        address indexed target,
        uint256 indexed transitionIndex,
        address[] operators,
        bytes32 inputsHash,
        uint256 anchorBlockNumber,
        bytes32 anchorBlockHash,
        string reasonURI
    );

    modifier onlyAuthority() {
        if (msg.sender != authority) revert NotAuthority();
        _;
    }

    constructor(ISchnorrSlashingRegistry _registry, address _authority) {
        if (address(_registry) == address(0) || _authority == address(0)) revert ZeroAddress();
        registry = _registry;
        authority = _authority;
        emit AuthorityChanged(_authority);
    }

    function setAuthority(address newAuthority) external onlyAuthority {
        if (newAuthority == address(0)) revert ZeroAddress();
        authority = newAuthority;
        emit AuthorityChanged(newAuthority);
    }

    /// @notice Set the economic penalty hook; zero for none.
    function setPenalty(ISlashPenalty newPenalty) external onlyAuthority {
        penalty = newPenalty;
        emit PenaltyChanged(address(newPenalty));
    }

    /// @notice The digest `e` names, rebuilt exactly as the consumer rebuilds it at settlement.
    function digestOf(SlashEvidence calldata e) public view returns (bytes32 digest, bytes32 inputs) {
        inputs = TransitionDigest.inputsHash(e.caller, e.anchorBlockNumber, e.anchorBlockHash, keccak256(e.callData));
        digest = TransitionDigest.digestCalldata(
            e.transitionIndex, block.chainid, e.target, e.targetFunction, inputs, e.storageUpdates, e.value
        );
    }

    /// @notice Check that `accused` are exactly the signers of the evidence's signature, without
    ///         slashing. Reverts with the failing check; returns the digest otherwise.
    function verifyEvidence(SlashEvidence calldata e, address[] calldata accused)
        public
        view
        returns (bytes32 digest, bytes32 inputs)
    {
        (digest, inputs) = digestOf(e);
        (uint256 sx, uint256 sy) = _signersAggregate(accused, e.nonSigners, e.refBlock);
        if (sx == 0 && sy == 0) revert InvalidSignature();
        if (!SchnorrVerify.verify(sx, uint8(sy & 1), digest, e.s, e.Raddr)) revert InvalidSignature();
    }

    /// @dev Σ accused, once `accused ∪ nonSigners` is shown to be the whole set at `refBlock`:
    ///      both lists sorted and disjoint, and their keys summing to `X_all` at that block.
    function _signersAggregate(address[] calldata accused, address[] calldata nonSigners, uint256 refBlock)
        private
        view
        returns (uint256 sx, uint256 sy)
    {
        if (accused.length == 0) revert NoAccused();
        _requireDisjoint(accused, nonSigners);
        (sx, sy) = _sumKeys(accused);
        (uint256 nx, uint256 ny) = _sumKeys(nonSigners);
        (nx, ny) = Secp256k1.add(sx, sy, nx, ny);
        (uint256 ax, uint256 ay) = registry.aggregateAt(refBlock);
        if (nx != ax || ny != ay) revert SignerSetMismatch();
    }

    /// @notice Slash the operators who signed the fraudulent digest in `e`.
    /// @param e         the signed digest's fields, inputs preimage and signature.
    /// @param accused   every operator that signed, strictly ascending.
    /// @param reasonURI where the off-chain re-execution showing the fraud is published.
    function slash(SlashEvidence calldata e, address[] calldata accused, string calldata reasonURI)
        external
        onlyAuthority
    {
        (bytes32 digest, bytes32 inputs) = verifyEvidence(e, accused);
        if (slashedDigest[digest]) revert AlreadySlashed(digest);
        slashedDigest[digest] = true;
        emit Slashed(
            digest, e.target, e.transitionIndex, accused, inputs, e.anchorBlockNumber, e.anchorBlockHash, reasonURI
        );

        registry.slash(accused);
        ISlashPenalty p = penalty;
        if (address(p) != address(0)) p.onSlash(accused, digest);
    }

    /// @dev Sum of the keys of a strictly ascending list of known identities.
    function _sumKeys(address[] calldata ids) private view returns (uint256 x, uint256 y) {
        address last = address(0);
        uint256 len = ids.length;
        for (uint256 i = 0; i < len; ++i) {
            address id = ids[i];
            if (id <= last) revert NotSortedOrOverlapping(id);
            last = id;
            (uint256 kx, uint256 ky) = registry.operatorKey(id);
            (x, y) = Secp256k1.add(x, y, kx, ky);
        }
    }

    /// @dev Both lists are strictly ascending, so one merge walk finds any shared identity.
    function _requireDisjoint(address[] calldata a, address[] calldata b) private pure {
        uint256 i = 0;
        uint256 j = 0;
        while (i < a.length && j < b.length) {
            if (a[i] == b[j]) revert NotSortedOrOverlapping(a[i]);
            if (a[i] < b[j]) ++i;
            else ++j;
        }
    }
}
