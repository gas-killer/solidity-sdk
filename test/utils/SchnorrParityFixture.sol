// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.29;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";

/// @notice Loads the aggregate-Schnorr parity vectors from `test/fixtures/schnorr-parity.json`.
///
/// The file is produced by the Gas Killer operator software's aggregate-Schnorr parity
/// generator: three operators' keys and proofs of possession, their aggregate key, and two
/// aggregate signatures over one message (all three signing, and operator 1 offline), assembled
/// exactly as the operators assemble them. Verifying them here through the real on-chain path is
/// the Rust⇄Solidity parity guarantee. The file is copied verbatim from the generator's output,
/// which the generator pins against drift on its own side.
///
/// `PARITY_CONVENTION_VERSION` is the signing-convention version these tests were written
/// against. The vectors are internally consistent, so stale ones would keep verifying here; a
/// fixture from another convention version fails setUp instead, so adopting new vectors is an
/// explicit change to this constant. The file is committed with these tests, so a fixture that
/// can't be read fails setUp rather than skipping: a skip would leave CI green with the whole
/// registry suite unrun.
abstract contract SchnorrParityFixture is Test {
    using stdJson for string;

    string internal constant PARITY_FIXTURE_PATH = "test/fixtures/schnorr-parity.json";
    uint256 internal constant PARITY_CONVENTION_VERSION = 1;

    // ---- operators (x, y, PoP) ----
    uint256[3] internal opX;
    uint256[3] internal opY;
    uint256[3] internal popS;
    address[3] internal popR;

    // ---- aggregate key X_all = Σ X_i, and the signed message ----
    uint256 internal xallX;
    uint256 internal xallY;
    bytes32 internal message;

    // ---- full participation (signers 0, 1, 2) ----
    uint256 internal fullS;
    address internal fullR;

    // ---- subset: operator 1 offline (signers 0, 2) ----
    uint256 internal subS;
    address internal subR;

    /// A signature with the message it signs.
    struct ParitySignature {
        bytes32 message;
        uint256 s;
        address r;
    }

    /// The full-participation signature, read into memory. Gas benchmarks pass it from memory so
    /// their brackets measure the registry, not the harness's own (possibly cold) storage reads.
    function _fullSignature() internal view returns (ParitySignature memory) {
        return ParitySignature(message, fullS, fullR);
    }

    /// The operator-1-offline signature, read into memory; see `_fullSignature`.
    function _subSignature() internal view returns (ParitySignature memory) {
        return ParitySignature(message, subS, subR);
    }

    /// Reads the fixture into storage. Fails setUp if the file can't be read or doesn't match the
    /// shape these tests assume.
    function _loadParityFixture() internal {
        string memory json;
        try vm.readFile(PARITY_FIXTURE_PATH) returns (string memory contents) {
            json = contents;
        } catch {
            revert(
                "can't read test/fixtures/schnorr-parity.json: it is committed with these tests, so restore it (or fix fs_permissions in foundry.toml)"
            );
        }

        assertEq(
            json.readUint(".conventionVersion"),
            PARITY_CONVENTION_VERSION,
            "schnorr-parity.json is from another signing-convention version; review the new vectors and bump PARITY_CONVENTION_VERSION"
        );

        uint256[] memory xs = json.readUintArray(".opX");
        uint256[] memory ys = json.readUintArray(".opY");
        uint256[] memory ss = json.readUintArray(".popS");
        address[] memory rs = json.readAddressArray(".popR");
        assertEq(xs.length, 3, "opX: three operators");
        assertEq(ys.length, 3, "opY: three operators");
        assertEq(ss.length, 3, "popS: three operators");
        assertEq(rs.length, 3, "popR: three operators");
        for (uint256 i = 0; i < 3; i++) {
            opX[i] = xs[i];
            opY[i] = ys[i];
            popS[i] = ss[i];
            popR[i] = rs[i];
        }

        // The tests hardcode which operators sign: all three, then everyone but operator 1.
        uint256[] memory fullSigners = new uint256[](3);
        (fullSigners[0], fullSigners[1], fullSigners[2]) = (0, 1, 2);
        uint256[] memory subSigners = new uint256[](2);
        (subSigners[0], subSigners[1]) = (0, 2);
        assertEq(json.readUintArray(".fullSigners"), fullSigners, "fullSigners: the tests assume operators 0, 1, 2");
        assertEq(json.readUintArray(".subSigners"), subSigners, "subSigners: the tests assume operator 1 is offline");

        xallX = json.readUint(".xallX");
        xallY = json.readUint(".xallY");
        message = json.readBytes32(".message");
        fullS = json.readUint(".fullS");
        fullR = json.readAddress(".fullR");
        subS = json.readUint(".subS");
        subR = json.readAddress(".subR");
    }
}
