// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.29;

import {Test, Vm} from "forge-std/Test.sol";
import {SchnorrStakeRegistry} from "../src/SchnorrStakeRegistry.sol";
import {SchnorrVerify} from "../src/libraries/SchnorrVerify.sol";
import {TransitionDigest} from "../src/libraries/TransitionDigest.sol";
import {ISchnorrSlashingRegistry} from "../src/interface/ISchnorrSlashingRegistry.sol";
import {GasKillerSlasher, SlashEvidence} from "../src/slashing/GasKillerSlasher.sol";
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
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        uint256 weightBefore = registry.totalWeight();

        vm.expectEmit(false, false, false, false, address(registry));
        emit SchnorrStakeRegistry.Slashed(signers[0], address(slasher));
        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "ipfs://reexecution");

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
        (bytes32 digest,) = slasher.digestOf(e);
        assertTrue(slasher.slashedDigest(digest), "digest recorded");
    }

    /// The slasher's digest is the consumer's own, for both encodings.
    function test_digestMatchesConsumer() public view {
        bytes32 inputs = TransitionDigest.inputsHash(CALLER, 990, keccak256("block"), keccak256(CALLDATA));
        SlashEvidence memory e;
        e.target = address(consumer);
        e.transitionIndex = 3;
        e.targetFunction = FN;
        e.storageUpdates = UPDATES;
        e.caller = CALLER;
        e.anchorBlockNumber = 990;
        e.anchorBlockHash = keccak256("block");
        e.callData = CALLDATA;

        (bytes32 digest, bytes32 gotInputs) = slasher.digestOf(e);
        assertEq(gotInputs, inputs, "inputs hash");
        assertEq(digest, consumer.getMessageHash(3, FN, inputs, UPDATES), "zero-value digest");

        e.value = 5;
        (digest,) = slasher.digestOf(e);
        assertEq(digest, consumer.getMessageHashWithValue(3, FN, inputs, UPDATES, 5), "valued digest");
    }

    function test_penaltyHookReceivesTheSigners() public {
        RecordingPenalty penalty = new RecordingPenalty();
        vm.prank(AUTHORITY);
        slasher.setPenalty(penalty);

        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "");

        (bytes32 digest,) = slasher.digestOf(e);
        assertEq(penalty.calls(), 1);
        assertEq(penalty.lastCount(), 3);
        assertEq(penalty.lastDigest(), digest);
    }

    /// The set changes after signing — a new operator joins, a signer and the non-signer leave —
    /// and the slash still attributes the signature through the checkpointed aggregate. An
    /// exited signer is barred from returning even though there is nothing left to eject.
    function test_attributesAgainstTheSetAtRefBlock() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());

        vm.roll(block.number + 5);
        _register(0xE1E1);
        registry.deregisterOperator(signers[1]);
        registry.deregisterOperator(e.nonSigners[0]);
        vm.roll(block.number + 5);

        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "");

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
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        registry.announceDeregister(signers[0]);
        assertEq(registry.pendingChangeCount(), 1);

        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "");
        assertEq(registry.pendingChangeCount(), 0, "announcement dropped");
        assertEq(registry.nextPossibleMutationBlock(), type(uint256).max);
    }

    /// An operator caught twice doesn't block the second slash of the others.
    function test_alreadySlashedOperatorIsSkipped() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "");

        // A second fraudulent digest signed by the same three at the same reference block.
        e.storageUpdates = hex"bad0";
        (bytes32 digest,) = slasher.digestOf(e);
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 7, digest);
        vm.prank(AUTHORITY);
        slasher.slash(e, signers, "");
        assertTrue(slasher.slashedDigest(digest));
    }

    // ---------------------------------------------------------------------------------------
    // What the authority cannot do
    // ---------------------------------------------------------------------------------------

    /// Naming the non-signer as a signer keeps the set sums right but the signature can't verify:
    /// an operator who didn't sign can't be framed.
    function test_cannotAccuseANonSigner() public {
        (SlashEvidence memory e,) = _evidence(_three(), _one());
        address[] memory everyone = _all();
        e.nonSigners = new address[](0);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slash(e, everyone, "");
    }

    function test_cannotOmitASigner() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        address[] memory two = new address[](2);
        (two[0], two[1]) = (signers[0], signers[2]);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SignerSetMismatch.selector);
        slasher.slash(e, two, "");
    }

    function test_rejectsOverlappingLists() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        e.nonSigners = new address[](1);
        e.nonSigners[0] = signers[0];
        vm.prank(AUTHORITY);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.NotSortedOrOverlapping.selector, signers[0]));
        slasher.slash(e, signers, "");
    }

    function test_rejectsUnsortedAccused() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        (signers[0], signers[1]) = (signers[1], signers[0]);
        vm.prank(AUTHORITY);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.NotSortedOrOverlapping.selector, signers[1]));
        slasher.slash(e, signers, "");
    }

    /// The inputs preimage is part of what was signed; presenting different inputs fails.
    function test_rejectsAPreimageThatWasNotSigned() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        e.callData = hex"deadbeef";
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.InvalidSignature.selector);
        slasher.slash(e, signers, "");
    }

    function test_rejectsTheWrongReferenceBlock() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        // Claim a reference block after another operator joined: the lists no longer cover the set.
        vm.roll(block.number + 1);
        _register(0xE1E1);
        e.refBlock = block.number;
        vm.roll(block.number + 1);
        vm.prank(AUTHORITY);
        vm.expectRevert(GasKillerSlasher.SignerSetMismatch.selector);
        slasher.slash(e, signers, "");
    }

    function test_onlyAuthoritySlashes() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        vm.expectRevert(GasKillerSlasher.NotAuthority.selector);
        slasher.slash(e, signers, "");
    }

    function test_sameDigestSlashesOnce() public {
        (SlashEvidence memory e, address[] memory signers) = _evidence(_three(), _one());
        vm.startPrank(AUTHORITY);
        slasher.slash(e, signers, "");
        (bytes32 digest,) = slasher.digestOf(e);
        vm.expectRevert(abi.encodeWithSelector(GasKillerSlasher.AlreadySlashed.selector, digest));
        slasher.slash(e, signers, "");
        vm.stopPrank();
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

    /// Evidence for a digest signed by `signers` at the previous block, with `nonSigners` absent.
    function _evidence(address[] memory signers, address[] memory nonSigners)
        private
        returns (SlashEvidence memory e, address[] memory)
    {
        e.target = address(consumer);
        e.transitionIndex = 0;
        e.targetFunction = FN;
        e.storageUpdates = UPDATES;
        e.caller = CALLER;
        e.anchorBlockNumber = block.number - 2;
        e.anchorBlockHash = keccak256("anchor");
        e.callData = CALLDATA;
        e.nonSigners = nonSigners;
        e.refBlock = block.number - 1;
        (bytes32 digest,) = slasher.digestOf(e);
        (e.s, e.Raddr) = SchnorrSigner.sign(_sumKeys(signers), 4242, digest);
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

    function _sortIds() private {
        for (uint256 i = 0; i < ids.length; ++i) {
            for (uint256 j = i + 1; j < ids.length; ++j) {
                if (ids[j] < ids[i]) (ids[i], ids[j]) = (ids[j], ids[i]);
            }
        }
    }
}
