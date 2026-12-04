// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.29;

import {Test, Vm} from "forge-std/Test.sol";
import {SchnorrStakeRegistry} from "../src/SchnorrStakeRegistry.sol";
import {SchnorrVerify} from "../src/libraries/SchnorrVerify.sol";
import {TransitionDigest} from "../src/libraries/TransitionDigest.sol";
import {ISchnorrSlashingRegistry} from "../src/interface/ISchnorrSlashingRegistry.sol";
import {GasKillerSlasher, SlashEvidence, TracedInputs} from "../src/slashing/GasKillerSlasher.sol";
import {Authorization} from "../src/libraries/TransitionDigest.sol";
import {ISlashPenalty} from "../src/slashing/ISlashPenalty.sol";
import {ArraySummation} from "../src/examples/array-summation/ArraySummation.sol";
import {SchnorrSigner} from "./utils/SchnorrSigner.sol";

contract RecordingPenalty is ISlashPenalty {
    address[] public lastOperators;
    bytes32 public lastDigest;
    uint256 public calls;

    function onSlash(address[] calldata operators, bytes32 digest) external {
        lastOperators = operators;
        lastDigest = digest;
        ++calls;
    }

    function lastCount() external view returns (uint256) {
        return lastOperators.length;
    }
}

contract RevertingPenalty is ISlashPenalty {
    function onSlash(address[] calldata, bytes32) external pure {
        revert("no bond");
    }
}

/// @notice The slasher proves on-chain exactly which operators signed a digest, against the
///         operator set at the signature's reference block, and has the registry eject and bar
///         them. Signatures are real: plain key aggregation means the signers' aggregate key is
///         `(Σ x_i)·G`, so signing with `Σ x_i mod n` yields the quorum signature.
contract GasKillerSlasherTest is Test {
    SchnorrStakeRegistry registry;
    GasKillerSlasher slasher;
    ArraySummation consumer;

    address constant AUTHORITY = address(0xA0);
    uint256 constant WEIGHT = 100;
    uint256[4] keys = [uint256(0xA11CE), 0xB0B, 0xCA401, 0xD00D];
    /// Operator identities, ascending.
    address[4] ids;
    /// Private key of each identity in `ids`.
    mapping(address => uint256) keyOf;

    bytes4 constant FN = bytes4(0x12345678);
    bytes constant UPDATES = hex"c0ffee";
    bytes constant CALLDATA = hex"12345678000000000000000000000000000000000000000000000000000000000000002a";
    address constant CALLER = address(0xCA11E5);

    function setUp() public {
        vm.roll(1000);
        registry = new SchnorrStakeRegistry(2, 3, address(this), 0);
        for (uint256 i = 0; i < keys.length; ++i) {
            _register(keys[i]);
            ids[i] = _identity(keys[i]);
            keyOf[ids[i]] = keys[i];
        }
        _sortIds();
        slasher = new GasKillerSlasher(ISchnorrSlashingRegistry(address(registry)), AUTHORITY);
        registry.setSlasher(address(slasher));
        consumer = new ArraySummation(address(1), address(registry), 4, 10, 1);
        vm.roll(block.number + 10);
    }

    // ---------------------------------------------------------------------------------------
    // Happy path
    // ---------------------------------------------------------------------------------------

    function test_slashesExactlyTheSigners() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        uint256 weightBefore = registry.totalWeight();

        vm.expectEmit(false, false, false, false, address(registry));
        emit SchnorrStakeRegistry.Slashed(signers[0], address(slasher));
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "ipfs://reexecution");

        for (uint256 i = 0; i < signers.length; ++i) {
            assertTrue(registry.isSlashed(signers[i]), "signer slashed");
            (,,, bool registered,,) = registry.operators(signers[i]);
            assertFalse(registered, "signer ejected");
        }
        address bystander = e.nonSigners[0];
        assertFalse(registry.isSlashed(bystander), "non-signer untouched");
        (,,, bool stillIn,,) = registry.operators(bystander);
        assertTrue(stillIn, "non-signer still registered");
        assertEq(registry.totalWeight(), weightBefore - 3 * WEIGHT, "signers' weight removed");
        bytes32 digest = slasher.digestOf(e);
        for (uint256 i = 0; i < signers.length; ++i) {
            assertTrue(slasher.slashedFor(digest, signers[i]), "recorded per signer");
        }
        assertFalse(slasher.slashedFor(digest, bystander), "non-signer not recorded");
    }

    /// The slasher's digest is the consumer's own, for both encodings, and its inputs hash is
    /// `TransitionDigest`'s.
    function test_digestMatchesConsumer() public view {
        TracedInputs memory t = TracedInputs(CALLER, 990, keccak256("block"), CALLDATA, 0, 0, new Authorization[](0));
        bytes32 inputs =
            TransitionDigest.inputsHash(CALLER, 990, keccak256("block"), keccak256(CALLDATA), 0, 0, bytes32(0));
        assertEq(slasher.inputsHashOf(t), inputs, "inputs hash");

        SlashEvidence memory e;
        e.target = address(consumer);
        e.transitionIndex = 3;
        e.targetFunction = FN;
        e.inputsHash = inputs;
        e.storageUpdates = UPDATES;
        assertEq(slasher.digestOf(e), consumer.getMessageHash(3, FN, inputs, UPDATES), "zero-value digest");

        e.value = 5;
        assertEq(slasher.digestOf(e), consumer.getMessageHashWithValue(3, FN, inputs, UPDATES, 5), "valued digest");
    }

    /// The gas limits and EIP-7702 authorizations a call was traced under are part of what the
    /// quorum commits to: a preimage that drops or changes any of them opens a different hash.
    function test_inputsHashBindsGasAndAuthorizations() public view {
        TracedInputs memory t = TracedInputs(CALLER, 990, keccak256("block"), CALLDATA, 0, 0, new Authorization[](0));
        bytes32 base = slasher.inputsHashOf(t);

        t.gasLimit = 1 << 40;
        bytes32 gas = slasher.inputsHashOf(t);
        assertTrue(gas != base, "tx gas limit");
        t.blockGasLimit = 1 << 40;
        assertTrue(slasher.inputsHashOf(t) != gas, "block gas limit");

        t.gasLimit = 0;
        t.blockGasLimit = 0;
        t.authorizations = new Authorization[](1);
        t.authorizations[0] = Authorization(1, address(0xDE1E), 7, 1, 2, 3);
        bytes32 authorized = slasher.inputsHashOf(t);
        assertTrue(authorized != base, "authorizations");
        assertEq(
            authorized,
            TransitionDigest.inputsHash(
                CALLER, 990, keccak256("block"), keccak256(CALLDATA), 0, 0, keccak256(abi.encode(t.authorizations))
            ),
            "authorizations hash"
        );
    }

    function test_slashPublishesTheOpenedInputs() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        bytes32 digest = slasher.digestOf(e);

        vm.expectEmit(true, false, false, true, address(slasher));
        emit GasKillerSlasher.InputsOpened(
            digest, CALLER, t.anchorBlockNumber, t.anchorBlockHash, keccak256(CALLDATA), 0, 0, bytes32(0)
        );
        vm.expectEmit(true, true, true, true, address(slasher));
        emit GasKillerSlasher.Slashed(digest, e.target, e.transitionIndex, signers, e.inputsHash, true, "uri");
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "uri");
    }

    function test_penaltyHookReceivesTheSigners() public {
        RecordingPenalty penalty = new RecordingPenalty();
        vm.prank(AUTHORITY);
        slasher.setPenalty(penalty);

        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");

        bytes32 digest = slasher.digestOf(e);
        assertEq(penalty.calls(), 1);
        assertEq(penalty.lastCount(), 3);
        assertEq(penalty.lastDigest(), digest);
    }

    /// The set changes after signing — a new operator joins, a signer and the non-signer leave —
    /// and the slash still attributes the signature through the checkpointed aggregate. An
    /// exited signer is barred from returning even though there is nothing left to eject.
    function test_attributesAgainstTheSetAtRefBlock() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());

        vm.roll(block.number + 5);
        _register(0xE1E1);
        registry.deregisterOperator(signers[1]);
        registry.deregisterOperator(e.nonSigners[0]);
        vm.roll(block.number + 5);

        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");

        assertTrue(registry.isSlashed(signers[1]), "exited signer marked");
        assertFalse(registry.isSlashed(_identity(0xE1E1)), "later joiner untouched");
        (,,, bool joined,,) = registry.operators(_identity(0xE1E1));
        assertTrue(joined, "later joiner still registered");

        (uint256 px, uint256 py) = SchnorrSigner.publicKey(keyOf[signers[1]]);
        (uint256 popS, address popR) = _pop(keyOf[signers[1]]);
        vm.expectRevert(abi.encodeWithSelector(SchnorrStakeRegistry.OperatorSlashed.selector, signers[1]));
        registry.registerOperator(px, py, WEIGHT, popS, popR);
    }

    function test_slashCancelsAnAnnouncedChange() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        registry.announceDeregister(signers[0]);
        assertEq(registry.pendingChangeCount(), 1);

        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");
        assertEq(registry.pendingChangeCount(), 0, "announcement dropped");
        assertEq(registry.nextPossibleMutationBlock(), type(uint256).max);
    }

    /// An operator caught twice doesn't block the second slash of the others.
    function test_alreadySlashedOperatorIsSkipped() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");

        // A second fraudulent digest signed by the same three at the same reference block.
        e.storageUpdates = hex"bad0";
        bytes32 digest = slasher.digestOf(e);
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 7, digest);
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");
        assertTrue(slasher.slashedFor(digest, signers[0]));
    }

    // ---------------------------------------------------------------------------------------
    // What the authority cannot do
    // ---------------------------------------------------------------------------------------

    /// Naming the non-signer as a signer keeps the set sums right but the signature can't verify:
    /// an operator who didn't sign can't be framed.
    function test_cannotAccuseANonSigner() public {
        (SlashEvidence memory e, TracedInputs memory t,) = _evidence(_three(), _one());
        address[] memory everyone = _all();
        e.nonSigners = new address[](0);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slash(e, t, everyone, "");
    }

    function test_cannotOmitASigner() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        address[] memory two = new address[](2);
        (two[0], two[1]) = (signers[0], signers[2]);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SignerSetMismatch.selector);
        slasher.slash(e, t, two, "");
    }

    function test_rejectsOverlappingLists() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        e.nonSigners = new address[](1);
        e.nonSigners[0] = signers[0];
        vm.prank(AUTHORITY);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.NotSortedOrOverlapping.selector, signers[0]));
        slasher.slash(e, t, signers, "");
    }

    function test_rejectsUnsortedAccused() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        (signers[0], signers[1]) = (signers[1], signers[0]);
        vm.prank(AUTHORITY);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.NotSortedOrOverlapping.selector, signers[1]));
        slasher.slash(e, t, signers, "");
    }

    /// The preimage must open the signed commitment; presenting different inputs fails.
    function test_rejectsAPreimageThatWasNotSigned() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        t.caller = address(0xBAD);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InputsMismatch.selector);
        slasher.slash(e, t, signers, "");
    }

    /// A commitment can't be repointed either: changing `inputsHash` changes the digest.
    function test_rejectsACommitmentThatWasNotSigned() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        t.callData = hex"12345678ff";
        e.inputsHash = slasher.inputsHashOf(t);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slash(e, t, signers, "");
    }

    /// A preimage whose selector isn't the signed `targetFunction` would publish a call that
    /// can't be replayed against the named function, so it's refused even when the signature
    /// over it is valid.
    function test_rejectsCalldataForAnotherFunction() public {
        TracedInputs memory t =
            TracedInputs(CALLER, block.number - 2, keccak256("anchor"), hex"deadbeef", 0, 0, new Authorization[](0));
        (SlashEvidence memory e, address[] memory signers) = _signed(_three(), _one(), slasher.inputsHashOf(t));
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SelectorMismatch.selector);
        slasher.slash(e, t, signers, "");
    }

    /// Calldata shorter than a selector goes with a zero `targetFunction`.
    function test_shortCalldataNeedsAZeroSelector() public {
        TracedInputs memory t =
            TracedInputs(CALLER, block.number - 2, keccak256("anchor"), hex"", 0, 0, new Authorization[](0));
        (SlashEvidence memory e, address[] memory signers) = _signed(_three(), _one(), slasher.inputsHashOf(t));
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SelectorMismatch.selector);
        slasher.slash(e, t, signers, "");

        e.targetFunction = bytes4(0);
        bytes32 digest = slasher.digestOf(e);
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 4242, digest);
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");
        assertTrue(registry.isSlashed(signers[0]));
    }

    // ---------------------------------------------------------------------------------------
    // A commitment nobody can open
    // ---------------------------------------------------------------------------------------

    /// A quorum that signs junk as `inputsHash` can't escape: the signed commitment is the
    /// evidence, with no preimage needed.
    function test_slashesAnUnopenableCommitment() public {
        (SlashEvidence memory e, address[] memory signers) = _signed(_three(), _one(), keccak256("junk"));
        bytes32 digest = slasher.digestOf(e);

        vm.expectEmit(true, true, true, true, address(slasher));
        emit GasKillerSlasher.Slashed(digest, e.target, e.transitionIndex, signers, keccak256("junk"), false, "uri");
        vm.prank(AUTHORITY);
        slasher.slashUnopened(e, signers, "uri");

        for (uint256 i = 0; i < signers.length; ++i) {
            assertTrue(registry.isSlashed(signers[i]), "signer slashed");
        }
        assertFalse(registry.isSlashed(e.nonSigners[0]), "non-signer untouched");
    }

    function test_unopenedSlashStillProvesTheSigners() public {
        (SlashEvidence memory e,) = _signed(_three(), _one(), bytes32(0));
        e.nonSigners = new address[](0);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slashUnopened(e, _all(), "");
    }

    function test_onlyAuthoritySlashesUnopened() public {
        (SlashEvidence memory e, address[] memory signers) = _signed(_three(), _one(), keccak256("junk"));
        vm.expectRevert(GasKillerSlasher.NotAuthority.selector);
        slasher.slashUnopened(e, signers, "");
    }

    function test_rejectsTheWrongReferenceBlock() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        // Claim a reference block after another operator joined: the lists no longer cover the set.
        vm.roll(block.number + 1);
        _register(0xE1E1);
        e.refBlock = block.number;
        vm.roll(block.number + 1);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SignerSetMismatch.selector);
        slasher.slash(e, t, signers, "");
    }

    function test_onlyAuthoritySlashes() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        vm.expectRevert(GasKillerSlasher.NotAuthority.selector);
        slasher.slash(e, t, signers, "");
    }

    function test_sameSignersSlashOncePerDigest() public {
        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        vm.startPrank(AUTHORITY);
        slasher.slash(e, t, signers, "");
        bytes32 digest = slasher.digestOf(e);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.AlreadySlashed.selector, digest));
        slasher.slash(e, t, signers, "");
        // A fresh signature from the same signers over the same digest changes nothing.
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 99, digest);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.AlreadySlashed.selector, digest));
        slasher.slash(e, t, signers, "");
        vm.stopPrank();
    }

    /// Another group that signed the same digest stays slashable after the first. Only the
    /// operators not yet slashed for it are slashed again and reach the penalty.
    function test_anotherSignerSetOfTheSameDigestIsSlashable() public {
        RecordingPenalty penalty = new RecordingPenalty();
        vm.prank(AUTHORITY);
        slasher.setPenalty(penalty);

        (SlashEvidence memory e, TracedInputs memory t, address[] memory first) = _evidence(_three(), _one());
        vm.prank(AUTHORITY);
        slasher.slash(e, t, first, "");

        // ids[0], ids[1] and ids[2] sign the same digest; ids[3] doesn't.
        address[] memory second = new address[](3);
        (second[0], second[1], second[2]) = (ids[0], ids[1], ids[2]);
        e.nonSigners = new address[](1);
        e.nonSigners[0] = ids[3];
        bytes32 digest = slasher.digestOf(e);
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(second), 777, digest);

        address[] memory fresh = new address[](1);
        fresh[0] = ids[2];
        vm.expectEmit(true, true, true, true, address(slasher));
        emit GasKillerSlasher.Slashed(digest, e.target, e.transitionIndex, fresh, e.inputsHash, true, "");
        vm.prank(AUTHORITY);
        slasher.slash(e, t, second, "");

        assertTrue(registry.isSlashed(ids[2]), "second set's new signer slashed");
        assertEq(penalty.calls(), 2);
        assertEq(penalty.lastCount(), 1, "penalty only sees the newly slashed");
        assertEq(penalty.lastOperators(0), ids[2]);
    }

    /// A penalty hook that reverts doesn't undo the ejection.
    function test_revertingPenaltyDoesNotBlockTheEjection() public {
        RevertingPenalty penalty = new RevertingPenalty();
        vm.prank(AUTHORITY);
        slasher.setPenalty(penalty);

        (SlashEvidence memory e, TracedInputs memory t, address[] memory signers) = _evidence(_three(), _one());
        bytes32 digest = slasher.digestOf(e);
        vm.expectEmit(true, true, false, false, address(slasher));
        emit GasKillerSlasher.PenaltyFailed(digest, address(penalty));
        vm.prank(AUTHORITY);
        slasher.slash(e, t, signers, "");

        for (uint256 i = 0; i < signers.length; ++i) {
            assertTrue(registry.isSlashed(signers[i]), "ejected despite the hook");
        }
    }

    function test_penaltyMustBeAContract() public {
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.NotAContract.selector);
        slasher.setPenalty(ISlashPenalty(address(0xBEEF)));

        vm.prank(AUTHORITY);
        slasher.setPenalty(ISlashPenalty(address(0)));
        assertEq(address(slasher.penalty()), address(0), "zero turns it off");
    }

    /// Colluders can register a key that is the sum of their own (`K3 = K1 + K2`, PoP signed with
    /// `sk1 + sk2`). A signature under it verifies as `{C3}` and as `{C1, C2}`, and no single call
    /// names all three, but each breakdown is slashable in its own call.
    function test_aSumKeyIsSlashedOneBreakdownAtATime() public {
        uint256 k3 = addmod(keyOf[ids[0]], keyOf[ids[1]], SchnorrVerify.N);
        _register(k3);
        address c3 = _identity(k3);
        keyOf[c3] = k3;
        vm.roll(block.number + 2);

        TracedInputs memory t =
            TracedInputs(CALLER, block.number - 2, keccak256("anchor"), CALLDATA, 0, 0, new Authorization[](0));
        address[] memory alone = new address[](1);
        alone[0] = c3;
        address[] memory rest = new address[](4);
        for (uint256 i = 0; i < 4; ++i) {
            rest[i] = ids[i];
        }
        (SlashEvidence memory e,) = _signed(alone, _sorted(rest), slasher.inputsHashOf(t));

        // All three at once sum to 2·K3, which the signature doesn't verify against.
        address[] memory all3 = new address[](3);
        (all3[0], all3[1], all3[2]) = (ids[0], ids[1], c3);
        e.nonSigners = new address[](2);
        (e.nonSigners[0], e.nonSigners[1]) = (ids[2], ids[3]);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slash(e, t, _sorted(all3), "");

        // {C3}, with the other four as non-signers.
        e.nonSigners = _sorted(rest);
        vm.prank(AUTHORITY);
        slasher.slash(e, t, alone, "");

        // {C1, C2}, with C3 and the two honest operators as non-signers.
        address[] memory pair = new address[](2);
        (pair[0], pair[1]) = (ids[0], ids[1]);
        address[] memory others = new address[](3);
        (others[0], others[1], others[2]) = (ids[2], ids[3], c3);
        e.nonSigners = _sorted(others);
        vm.prank(AUTHORITY);
        slasher.slash(e, t, pair, "");

        assertTrue(registry.isSlashed(c3) && registry.isSlashed(ids[0]) && registry.isSlashed(ids[1]));
        assertFalse(registry.isSlashed(ids[2]) || registry.isSlashed(ids[3]), "honest operators untouched");
    }

    function test_registryOnlyTakesSlashesFromTheSlasher() public {
        address[] memory one = new address[](1);
        one[0] = ids[0];
        vm.expectRevert(SchnorrStakeRegistry.NotSlasher.selector);
        registry.slash(one);

        registry.setSlasher(address(0));
        vm.prank(address(slasher));
        vm.expectRevert(SchnorrStakeRegistry.NotSlasher.selector);
        registry.slash(one);
    }

    function test_onlyOwnerSetsTheSlasher() public {
        vm.prank(AUTHORITY);
        vm.expectRevert(SchnorrStakeRegistry.NotOwner.selector);
        registry.setSlasher(AUTHORITY);
    }

    function test_authorityHandover() public {
        vm.prank(AUTHORITY);
        slasher.setAuthority(address(0xB0));
        assertEq(slasher.authority(), address(0xB0));
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.NotAuthority.selector);
        slasher.setAuthority(AUTHORITY);
    }

    // ---------------------------------------------------------------------------------------
    // Aggregate checkpoints
    // ---------------------------------------------------------------------------------------

    function test_aggregateAtTracksEveryMutation() public {
        uint256 before = block.number - 1;
        (uint256 x0, uint256 y0) = (registry.aggX(), registry.aggY());

        vm.roll(block.number + 1);
        uint256 changed = block.number;
        registry.deregisterOperator(ids[0]);
        // A second mutation in the same block collapses into the same checkpoint.
        registry.deregisterOperator(ids[1]);
        (uint256 x1, uint256 y1) = (registry.aggX(), registry.aggY());
        vm.roll(block.number + 3);

        (uint256 ax, uint256 ay) = registry.aggregateAt(before);
        assertEq(ax, x0);
        assertEq(ay, y0);
        (ax, ay) = registry.aggregateAt(changed - 1);
        assertEq(ax, x0, "the block before the change keeps the old set");
        (ax, ay) = registry.aggregateAt(changed);
        assertEq(ax, x1, "the change's own block verifies against the new set");
        assertEq(ay, y1);
        (ax, ay) = registry.aggregateAt(block.number - 1);
        assertEq(ax, x1);
    }

    function test_aggregateAtBounds() public {
        vm.expectRevert(SchnorrStakeRegistry.FutureReferenceBlock.selector);
        registry.aggregateAt(block.number);
        vm.expectRevert(abi.encodeWithSelector(SchnorrStakeRegistry.NoAggregateAt.selector, uint256(999)));
        registry.aggregateAt(999);
        (uint256 x, uint256 y) = registry.aggregateAt(1000);
        assertEq(x, registry.aggX(), "deployment block, after setUp's same-block registrations");
        assertEq(y, registry.aggY());
    }

    function test_reportsTheSlashingInterface() public view {
        assertTrue(registry.supportsInterface(type(ISchnorrSlashingRegistry).interfaceId));
    }

    // ---------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------

    function _three() private view returns (address[] memory s) {
        s = new address[](3);
        (s[0], s[1], s[2]) = (ids[0], ids[1], ids[3]);
    }

    function _one() private view returns (address[] memory n) {
        n = new address[](1);
        n[0] = ids[2];
    }

    function _all() private view returns (address[] memory a) {
        a = new address[](4);
        for (uint256 i = 0; i < 4; ++i) {
            a[i] = ids[i];
        }
    }

    /// Evidence for a digest signed by `signers` at the previous block, with `nonSigners` absent,
    /// and the traced call that opens its `inputsHash`.
    function _evidence(address[] memory signers, address[] memory nonSigners)
        private
        returns (SlashEvidence memory e, TracedInputs memory t, address[] memory)
    {
        t = TracedInputs(CALLER, block.number - 2, keccak256("anchor"), CALLDATA, 0, 0, new Authorization[](0));
        (e,) = _signed(signers, nonSigners, slasher.inputsHashOf(t));
        return (e, t, signers);
    }

    /// Evidence for a digest committing to `inputsHash`, signed by `signers` at the previous block.
    function _signed(address[] memory signers, address[] memory nonSigners, bytes32 inputsHash)
        private
        returns (SlashEvidence memory e, address[] memory)
    {
        e.target = address(consumer);
        e.transitionIndex = 0;
        e.targetFunction = FN;
        e.inputsHash = inputsHash;
        e.storageUpdates = UPDATES;
        e.nonSigners = nonSigners;
        e.refBlock = block.number - 1;
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 4242, slasher.digestOf(e));
        return (e, signers);
    }

    function _sumKeys(address[] memory signers) private view returns (uint256 sum) {
        for (uint256 i = 0; i < signers.length; ++i) {
            sum = addmod(sum, keyOf[signers[i]], SchnorrVerify.N);
        }
    }

    function _register(uint256 key) private {
        (uint256 px, uint256 py) = SchnorrSigner.publicKey(key);
        (uint256 popS, address popR) = _pop(key);
        registry.registerOperator(px, py, WEIGHT, popS, popR);
    }

    function _pop(uint256 key) private returns (uint256, address) {
        return SchnorrSigner.sign(key, uint256(keccak256(abi.encode("pop", key))), registry.popMessage(_identity(key)));
    }

    function _identity(uint256 key) private returns (address) {
        (uint256 px, uint256 py) = SchnorrSigner.publicKey(key);
        return registry.pointAddress(px, py);
    }

    function _sorted(address[] memory a) private pure returns (address[] memory) {
        for (uint256 i = 0; i < a.length; ++i) {
            for (uint256 j = i + 1; j < a.length; ++j) {
                if (a[j] < a[i]) (a[i], a[j]) = (a[j], a[i]);
            }
        }
        return a;
    }

    function _sortIds() private {
        for (uint256 i = 0; i < ids.length; ++i) {
            for (uint256 j = i + 1; j < ids.length; ++j) {
                if (ids[j] < ids[i]) (ids[i], ids[j]) = (ids[j], ids[i]);
            }
        }
    }
}
