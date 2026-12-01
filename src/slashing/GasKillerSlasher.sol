// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

import {Secp256k1} from "../libraries/Secp256k1.sol";
import {SchnorrVerify} from "../libraries/SchnorrVerify.sol";
import {TransitionDigest, Authorization} from "../libraries/TransitionDigest.sol";
import {ISchnorrSlashingRegistry} from "../interface/ISchnorrSlashingRegistry.sol";
import {ISlashPenalty} from "./ISlashPenalty.sol";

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
