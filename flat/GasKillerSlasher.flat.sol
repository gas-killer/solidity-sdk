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
    /// @dev Called once per operator and digest: `operators` leaves out any already slashed for
    ///      `digest`. It can include operators already slashed for another digest. A revert here
    ///      is caught and reported as `PenaltyFailed`; the operators stay ejected either way.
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

// src/slashing/GasKillerSlasher.sol

/// @notice A signed single-transition digest and its signature.
/// @param target          the consumer contract the digest names.
/// @param transitionIndex the transition index the digest names.
/// @param targetFunction  the selector the digest names.
/// @param inputsHash      the inputs commitment the digest names, exactly as signed.
/// @param storageUpdates  the signed program.
/// @param value           the `msg.value` the digest binds (zero for the six-field encoding).
/// @param s               aggregate Schnorr response scalar.
/// @param Raddr           aggregate nonce address `address(R)`.
/// @param nonSigners      operators in the set at `refBlock` that did not sign, ascending.
/// @param refBlock        the reference block the signature was assembled against.
struct SlashEvidence {
    address target;
    uint256 transitionIndex;
    bytes4 targetFunction;
    bytes32 inputsHash;
    bytes storageUpdates;
    uint256 value;
    uint256 s;
    address Raddr;
    address[] nonSigners;
    uint256 refBlock;
}

/// @notice The preimage of an `inputsHash`: the call the quorum says it traced.
/// @param caller            `msg.sender` the call was traced with.
/// @param anchorBlockNumber block whose state the call was traced against.
/// @param anchorBlockHash   hash of that block.
/// @param callData          full calldata of the traced call, selector included.
/// @param gasLimit          transaction gas limit it was traced under; zero for the chain's own.
/// @param blockGasLimit     block gas limit it was traced under; zero for the anchor block's own.
/// @param authorizations    EIP-7702 authorizations it was traced with, in signed order.
struct TracedInputs {
    address caller;
    uint256 anchorBlockNumber;
    bytes32 anchorBlockHash;
    bytes callData;
    uint256 gasLimit;
    uint256 blockGasLimit;
    Authorization[] authorizations;
}

/// @title GasKillerSlasher
/// @notice Slashes the operators who signed a fraudulent Gas Killer transition.
///
/// @dev **Trust model (MVP).** Whether a transition is fraudulent is decided off-chain by the
///      slashing `authority` (a multisig). This contract does not re-execute anything. What it
///      proves on-chain is *who signed exactly this*:
///
///      1. The digest is rebuilt from the evidence with `TransitionDigest`, the signed
///         `inputsHash` included.
///      2. `accused ∪ nonSigners` must cover the operator set at `refBlock`: the lists are
///         strictly ascending and disjoint, and their keys sum to the registry's checkpointed
///         `X_all` at `refBlock`.
///      3. The signature must verify against `Σ accused`, the aggregate of the signers.
///
///      A matching sum doesn't always mean matching sets. Proof of possession at registration
///      means every key's secret is known to whoever registered it, so no one can register a key
///      built from an honest operator's key. But operators who collude can register a key that
///      is a sum of their own (`K3 = K1 + K2`, with the PoP signed by `sk1 + sk2`). A signature
///      under `K3` then verifies against `{K1, K2}` as well, and the slasher accepts either
///      breakdown. So every accused key is controlled by the signers, and an honest operator
///      who didn't sign can't be named. But one call may not reach the whole colluding group:
///      slash each breakdown separately. `slashedFor` is per operator, so the later calls go
///      through.
///
///      So the authority can only slash operators whose secret is in a valid signature over the
///      digest it presents. It is trusted only on the question of fraud. No threshold is checked: signing a fraudulent digest is the
///      offense, whether or not it ever settled.
///
///      There are two offenses:
///
///      - `slash`: a wrong transition. The authority opens `inputsHash` with the traced call,
///        re-executes it and finds that it does not produce the signed `storageUpdates`. The
///        preimage is checked against the signed commitment and published.
///      - `slashUnopened`: a commitment nobody can open. Settlement treats `inputsHash` as
///        opaque, so a quorum could sign one with no known preimage (zero, or random bytes) to
///        make its transition impossible to re-execute. Signing such a commitment is itself the
///        offense; the authority's judgment is that no honest trace has that `inputsHash`.
///
///      Not checked on-chain, because neither bears on who signed: that `anchorBlockNumber` is
///      at or before `refBlock`, and that `target` settles against this `registry` (a consumer
///      can change registries after the signature). The signature is attributed against this
///      registry's set at `refBlock` either way.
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
    /// @notice Whether `operator` has been slashed for signing `digest`. Kept per operator, not
    ///         per digest: different signer sets can sign the same digest (another round, or after
    ///         the set changed), and each must stay slashable once another has been.
    mapping(bytes32 digest => mapping(address operator => bool)) public slashedFor;

    error NotAuthority();
    error ZeroAddress();
    error NotAContract();
    error NoAccused();
    error NotSortedOrOverlapping(address operator);
    error SignerSetMismatch();
    error InvalidSignature();
    error InputsMismatch();
    error SelectorMismatch();
    error AlreadySlashed(bytes32 digest);

    event AuthorityChanged(address indexed authority);
    event PenaltyChanged(address indexed penalty);
    /// @notice A slash. `operators` are the accused not already slashed for this digest.
    ///         `inputsOpened` tells the two offenses apart; when it is true, `InputsOpened` for the
    ///         same digest precedes this event.
    event Slashed(
        bytes32 indexed digest,
        address indexed target,
        uint256 indexed transitionIndex,
        address[] operators,
        bytes32 inputsHash,
        bool inputsOpened,
        string reasonURI
    );
    /// @notice The preimage of a slashed digest's `inputsHash`. The calldata and authorizations
    ///         themselves are in the slashing transaction's calldata, so anyone can re-execute the call.
    event InputsOpened(
        bytes32 indexed digest,
        address caller,
        uint256 anchorBlockNumber,
        bytes32 anchorBlockHash,
        bytes32 calldataHash,
        uint256 gasLimit,
        uint256 blockGasLimit,
        bytes32 authorizationsHash
    );
    /// @notice The penalty hook reverted. The operators were still ejected and barred.
    event PenaltyFailed(bytes32 indexed digest, address indexed penalty);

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
    /// @dev Must be a contract: a call to an address with no code reverts before `try` can catch it.
    function setPenalty(ISlashPenalty newPenalty) external onlyAuthority {
        if (address(newPenalty) != address(0) && address(newPenalty).code.length == 0) revert NotAContract();
        penalty = newPenalty;
        emit PenaltyChanged(address(newPenalty));
    }

    /// @notice The digest `e` names, rebuilt exactly as the consumer rebuilds it at settlement.
    function digestOf(SlashEvidence calldata e) public view returns (bytes32) {
        return TransitionDigest.digestCalldata(
            e.transitionIndex, block.chainid, e.target, e.targetFunction, e.inputsHash, e.storageUpdates, e.value
        );
    }

    /// @notice The `inputsHash` that `t` opens.
    function inputsHashOf(TracedInputs calldata t) public pure returns (bytes32) {
        return TransitionDigest.inputsHash(
            t.caller,
            t.anchorBlockNumber,
            t.anchorBlockHash,
            keccak256(t.callData),
            t.gasLimit,
            t.blockGasLimit,
            TransitionDigest.authorizationsHash(t.authorizations)
        );
    }

    /// @notice Check that `t` opens the evidence's `inputsHash` and names its function: its
    ///         selector is `targetFunction`, or calldata shorter than a selector goes with a
    ///         zero `targetFunction`.
    function verifyInputs(SlashEvidence calldata e, TracedInputs calldata t) public pure {
        if (inputsHashOf(t) != e.inputsHash) revert InputsMismatch();
        bytes4 selector = t.callData.length >= 4 ? bytes4(t.callData[:4]) : bytes4(0);
        if (selector != e.targetFunction) revert SelectorMismatch();
    }

    /// @notice Check that `accused` are exactly the signers of the evidence's signature, without
    ///         slashing. Reverts with the failing check; returns the digest otherwise.
    function verifyEvidence(SlashEvidence calldata e, address[] calldata accused) public view returns (bytes32 digest) {
        digest = digestOf(e);
        (uint256 sx, uint256 sy) = _signersAggregate(accused, e.nonSigners, e.refBlock);
        if (sx == 0 && sy == 0) revert InvalidSignature();
        if (!SchnorrVerify.verify(sx, uint8(sy & 1), digest, e.s, e.Raddr)) revert InvalidSignature();
    }

    /// @notice Slash the operators who signed a wrong transition.
    /// @param e         the signed digest's fields and signature.
    /// @param t         the traced call that opens `e.inputsHash`.
    /// @param accused   every operator that signed, strictly ascending.
    /// @param reasonURI where the off-chain re-execution showing the fraud is published.
    function slash(
        SlashEvidence calldata e,
        TracedInputs calldata t,
        address[] calldata accused,
        string calldata reasonURI
    ) external onlyAuthority {
        verifyInputs(e, t);
        bytes32 digest = verifyEvidence(e, accused);
        _emitInputsOpened(digest, t);
        _slash(e, digest, accused, true, reasonURI);
    }

    function _emitInputsOpened(bytes32 digest, TracedInputs calldata t) private {
        emit InputsOpened(
            digest,
            t.caller,
            t.anchorBlockNumber,
            t.anchorBlockHash,
            keccak256(t.callData),
            t.gasLimit,
            t.blockGasLimit,
            TransitionDigest.authorizationsHash(t.authorizations)
        );
    }

    /// @notice Slash the operators who signed an `inputsHash` that no honest trace opens.
    /// @param e         the signed digest's fields and signature.
    /// @param accused   every operator that signed, strictly ascending.
    /// @param reasonURI where the case that the commitment cannot be opened is published.
    function slashUnopened(SlashEvidence calldata e, address[] calldata accused, string calldata reasonURI)
        external
        onlyAuthority
    {
        _slash(e, verifyEvidence(e, accused), accused, false, reasonURI);
    }

    /// @dev Ejects the accused not yet slashed for `digest`, then runs the penalty hook on them.
    ///      A hook that reverts doesn't undo the ejection. Its revert data isn't copied, so a
    ///      hook can't make the slash run out of gas by returning a huge reason.
    function _slash(
        SlashEvidence calldata e,
        bytes32 digest,
        address[] calldata accused,
        bool inputsOpened,
        string calldata reasonURI
    ) private {
        address[] memory fresh = new address[](accused.length);
        uint256 n = 0;
        mapping(address => bool) storage done = slashedFor[digest];
        for (uint256 i = 0; i < accused.length; ++i) {
            address id = accused[i];
            if (done[id]) continue;
            done[id] = true;
            fresh[n++] = id;
        }
        if (n == 0) revert AlreadySlashed(digest);
        assembly ("memory-safe") {
            mstore(fresh, n)
        }

        emit Slashed(digest, e.target, e.transitionIndex, fresh, e.inputsHash, inputsOpened, reasonURI);
        registry.slash(fresh);

        ISlashPenalty p = penalty;
        if (address(p) != address(0)) {
            try p.onSlash(fresh, digest) {}
            catch {
                emit PenaltyFailed(digest, address(p));
            }
        }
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
