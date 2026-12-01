// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.27;

import {Secp256k1} from "../libraries/Secp256k1.sol";
import {SchnorrVerify} from "../libraries/SchnorrVerify.sol";
import {TransitionDigest} from "../libraries/TransitionDigest.sol";
import {ISchnorrSlashingRegistry} from "../interface/ISchnorrSlashingRegistry.sol";
import {ISlashPenalty} from "./ISlashPenalty.sol";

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
