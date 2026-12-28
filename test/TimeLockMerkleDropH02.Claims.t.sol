// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";

/// @notice Claim behaviour with real multi-level proofs: the production runtime with only `MERKLE_ROOT`
/// swapped for the root of a seven-leaf test tree (see `DropFixture`). Position p of the tree holds the
/// leaf of index p; alice owns indexes 0..3 and bob 4..6.
contract TimeLockMerkleDropH02ClaimsTest is DropFixture {
    TimeLockMerkleDropH02 internal drop;

    address internal mallory = makeAddr("mallory");

    /// @dev Storage slot of the private claim bitmap: slot 0 is ReentrancyGuard's status.
    uint256 internal constant BITMAP_SLOT = 1;

    function setUp() public {
        _buildTree();
        drop = _deployWithRoot(treeRoot);
    }

    /// @dev The honest claim of the leaf at `position`: its own index, sent by its own claimant.
    function _claim(uint256 position) internal {
        bytes32[] memory proof = _proofFor(position);
        vm.prank(leafClaimants[position]);
        drop.claim(leafIndexes[position], leaves[position], proof);
    }

    /// @dev Puts the leaf of (`index`, `claimant`) at `position` and deploys the drop on the new root.
    function _redeployWithLeaf(uint256 position, uint256 encoding, uint256 index, address claimant) internal {
        _setLeaf(position, encoding, index, claimant);
        drop = _deployWithRoot(treeRoot);
    }

    function _expectInvalidProof(address caller, uint256 index, bytes32 leaf, bytes32[] memory proof) internal {
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(caller);
        drop.claim(index, leaf, proof);
    }

    // ─────────────────────────────────────────── the fixture ───────────────────────────────────────────

    function test_fixture_onlyTheRootDiffersFromProduction() public {
        TimeLockMerkleDropH02 production = _deployProduction();
        (bytes memory back, uint256 replaced) = _replaceWord(address(drop).code, treeRoot, PRODUCTION_ROOT);
        assertGt(replaced, 0);
        assertEq(keccak256(back), keccak256(address(production).code), "patched runtime differs beyond the root");

        assertEq(drop.MERKLE_ROOT(), treeRoot);
        assertEq(drop.DROP_HOUR(), 2);
        assertEq(drop.UNLOCK_AT(), UNLOCK_AT);
        assertEq(drop.EXPIRES_AT(), EXPIRES_AT);
        assertEq(drop.owner(), OWNER);
    }

    function test_fixture_treeMatchesOpenZeppelinVerification() public view {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            bytes32[] memory proof = _proofFor(i);
            assertTrue(MerkleProof.verify(proof, treeRoot, leaves[i]), "test tree is not an OZ tree");
            assertTrue(drop.verifyLeaf(leaves[i], proof), "verifyLeaf");
            assertTrue(drop.isBoundLeaf(leaves[i], leafIndexes[i], leafClaimants[i]), "isBoundLeaf");
        }
        // Leaves 0..5 sit three levels deep; leaf 6 has no sibling on the lowest level and moves up once.
        assertEq(_proofFor(0).length, 3);
        assertEq(_proofFor(6).length, 2);
    }

    /// @dev The fixture's default leaf is the one OpenZeppelin's merkle-tree library builds for
    /// `StandardMerkleTree.of([[index, claimant]], ["uint256", "address"])`.
    function test_fixture_defaultLeafIsTheOpenZeppelinStandardLeaf() public view {
        assertEq(leaves[0], keccak256(bytes.concat(keccak256(abi.encode(uint256(0), alice)))));
        assertEq(leaves[6], keccak256(bytes.concat(keccak256(abi.encode(uint256(6), bob)))));
    }

    // ─────────────────────────────────────── the window, by vm.warp ───────────────────────────────────────

    function test_claim_revertsOneSecondBeforeUnlock() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        _assertUnclaimed(drop, 0);
    }

    function test_claim_succeedsExactlyAtUnlock() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.DropClaimed(2, 0, alice, leaves[0], uint64(UNLOCK_AT));
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);

        assertTrue(drop.isClaimed(0));
        _assertRecord(drop, 0, alice, leaves[0], UNLOCK_AT);
    }

    function test_claim_succeedsOneSecondBeforeExpiry() public {
        bytes32[] memory proof = _proofFor(6);
        vm.warp(EXPIRES_AT - 1);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.DropClaimed(2, 6, bob, leaves[6], uint64(EXPIRES_AT - 1));
        vm.prank(bob);
        drop.claim(6, leaves[6], proof);

        assertTrue(drop.isClaimed(6));
        _assertRecord(drop, 6, bob, leaves[6], EXPIRES_AT - 1);
    }

    function test_claim_revertsExactlyAtExpiry() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        _assertUnclaimed(drop, 0);
    }

    function test_claim_revertsLongAfterExpiry() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(EXPIRES_AT + 365 days);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_everyLeafCanBeClaimedOnce() public {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            vm.warp(UNLOCK_AT + i * 1 hours);
            _claim(i);
            assertTrue(drop.isClaimed(i));
            _assertRecord(drop, i, leafClaimants[i], leaves[i], UNLOCK_AT + i * 1 hours);
        }
        _assertUnclaimed(drop, LEAF_COUNT);
    }

    // ────────────────────────────────────────────── duplicates ──────────────────────────────────────────────

    function test_claim_revertsOnDuplicateBySameCaller() public {
        vm.warp(UNLOCK_AT);
        _claim(3);

        bytes32[] memory proof = _proofFor(3);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(alice);
        drop.claim(3, leaves[3], proof);
    }

    function test_claim_revertsOnDuplicateByAnotherCallerAndLeaf() public {
        vm.warp(UNLOCK_AT);
        _claim(3);

        // Another caller, another valid leaf, later in the window: the index is still taken.
        bytes32[] memory proof = _proofFor(4);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(3, leaves[4], proof);

        _assertRecord(drop, 3, alice, leaves[3], UNLOCK_AT);
    }

    // ───────────────────────────────────────────── invalid proofs ─────────────────────────────────────────────
    // Each of these is sent by alice for her own index 0, so the Merkle proof is the only thing wrong.

    function test_claim_revertsOnWrongLeaf() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);
        _expectInvalidProof(alice, 0, keccak256("not in the tree"), proof);
        _assertUnclaimed(drop, 0);
    }

    function test_claim_revertsOnProofOfAnotherLeaf() public {
        bytes32[] memory proof = _proofFor(2);
        vm.warp(UNLOCK_AT);
        _expectInvalidProof(alice, 0, leaves[0], proof);
    }

    function test_claim_revertsOnTamperedProof() public {
        bytes32[] memory proof = _proofFor(0);
        proof[1] = bytes32(uint256(proof[1]) ^ 1);
        vm.warp(UNLOCK_AT);
        _expectInvalidProof(alice, 0, leaves[0], proof);
    }

    function test_claim_revertsOnTruncatedAndPaddedProofs() public {
        bytes32[] memory full = _proofFor(0);
        vm.warp(UNLOCK_AT);

        bytes32[] memory truncated = new bytes32[](full.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = full[i];
        }
        _expectInvalidProof(alice, 0, leaves[0], truncated);

        bytes32[] memory padded = new bytes32[](full.length + 1);
        for (uint256 i; i < full.length; ++i) {
            padded[i] = full[i];
        }
        _expectInvalidProof(alice, 0, leaves[0], padded);

        _expectInvalidProof(alice, 0, leaves[0], new bytes32[](0));

        _assertUnclaimed(drop, 0);
    }

    function test_claim_productionRootIsNotALeafOfTheTestTree() public {
        vm.warp(UNLOCK_AT);
        _expectInvalidProof(alice, 0, PRODUCTION_ROOT, new bytes32[](0));
    }

    // ───────────────────────────────────────────── order of checks ─────────────────────────────────────────────

    function test_claim_timeChecksComeBeforeProofChecks() public {
        bytes32[] memory empty = new bytes32[](0);

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        drop.claim(0, bytes32(0), empty);

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        drop.claim(0, bytes32(0), empty);
    }

    function test_claim_expiryComesBeforeAlreadyClaimed() public {
        vm.warp(UNLOCK_AT);
        _claim(0);

        bytes32[] memory proof = _proofFor(0);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_alreadyClaimedComesBeforeInvalidProof() public {
        vm.warp(UNLOCK_AT);
        _claim(0);

        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        drop.claim(0, bytes32(0), new bytes32[](0));

        // Also before the caller check: someone else resending alice's claim learns it is taken.
        bytes32[] memory proof = _proofFor(0);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(mallory);
        drop.claim(0, leaves[0], proof);
    }

    // ───────────────────────────────────────────── the packed bitmap ─────────────────────────────────────────────

    function _bitmapWord(uint256 wordIndex) internal view returns (uint256) {
        return uint256(vm.load(address(drop), keccak256(abi.encode(wordIndex, BITMAP_SLOT))));
    }

    function test_claim_packs256IndexesPerStorageWord() public {
        // Alice's leaves, for indexes on both sides of a word boundary and for the largest index.
        _setLeaf(2, 0, 255, alice);
        _setLeaf(3, 0, 256, alice);
        _setLeaf(4, 0, 257, alice);
        _redeployWithLeaf(5, 0, type(uint256).max, alice);

        vm.warp(UNLOCK_AT);
        _claim(0);
        assertEq(_bitmapWord(0), 1);
        _claim(1);
        assertEq(_bitmapWord(0), 3);
        _claim(2);
        assertEq(_bitmapWord(0), 3 | (uint256(1) << 255));
        assertEq(_bitmapWord(1), 0);
        _claim(3);
        assertEq(_bitmapWord(1), 1);
        _claim(4);
        assertEq(_bitmapWord(1), 3);
        _claim(5);
        assertEq(_bitmapWord(type(uint256).max >> 8), uint256(1) << 255);

        assertTrue(drop.isClaimed(0));
        assertTrue(drop.isClaimed(1));
        assertTrue(drop.isClaimed(255));
        assertTrue(drop.isClaimed(256));
        assertTrue(drop.isClaimed(257));
        assertTrue(drop.isClaimed(type(uint256).max));
        assertFalse(drop.isClaimed(2));
        assertFalse(drop.isClaimed(254));
        assertFalse(drop.isClaimed(258));
        assertFalse(drop.isClaimed(512));
        assertFalse(drop.isClaimed(type(uint256).max - 1));
    }

    // ───────────────────────────── the leaf belongs to its own index and its own caller ─────────────────────────────

    /// @dev OpenZeppelin's verification returns the leaf unchanged for an empty proof, so the root
    /// "verifies" for anyone. It is not a leaf of any (index, caller), so it records nothing.
    function test_binding_rootWithEmptyProofRecordsNothing() public {
        bytes32[] memory empty = new bytes32[](0);
        assertTrue(drop.verifyLeaf(treeRoot, empty));

        vm.warp(UNLOCK_AT);
        _expectInvalidProof(mallory, 0, treeRoot, empty);
        _expectInvalidProof(mallory, 11, treeRoot, empty);
        _expectInvalidProof(mallory, type(uint256).max, treeRoot, empty);
        _expectInvalidProof(alice, 0, treeRoot, empty);
        _expectInvalidProof(OWNER, 0, treeRoot, empty);

        _assertUnclaimed(drop, 0);
        _assertUnclaimed(drop, 11);
        _assertUnclaimed(drop, type(uint256).max);
    }

    /// @dev A pending or mined claim, resent word for word from another address, records nothing.
    function test_binding_copiedLeafAndProofRecordNothingForAnotherCaller() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);

        _expectInvalidProof(mallory, 0, leaves[0], proof);
        _expectInvalidProof(bob, 0, leaves[0], proof);
        _expectInvalidProof(OWNER, 0, leaves[0], proof);
        _assertUnclaimed(drop, 0);

        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        _assertRecord(drop, 0, alice, leaves[0], UNLOCK_AT);
    }

    /// @dev One leaf and proof are good for one index: the leaf's own.
    function test_binding_leafCannotBeUsedForAnotherIndex() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);
        _claim(0);

        // By a stranger, for bob's index and for an index nobody has.
        _expectInvalidProof(mallory, 4, leaves[0], proof);
        _expectInvalidProof(mallory, 999, leaves[0], proof);
        // By the leaf's own claimant: her leaf of index 0 is not a leaf of her index 1 or of 999.
        _expectInvalidProof(alice, 1, leaves[0], proof);
        _expectInvalidProof(alice, 999, leaves[0], proof);

        _assertUnclaimed(drop, 1);
        _assertUnclaimed(drop, 4);
        _assertUnclaimed(drop, 999);
    }

    /// @dev Every element of a published proof is a node of the tree and verifies with the rest of the
    /// proof. None of them is a leaf of the sender, so none can be claimed with.
    function test_binding_innerNodesAndSiblingLeavesRecordNothing() public {
        bytes32 inner = MerkleTreeLib.hashPair(leaves[0], leaves[1]);
        bytes32[] memory full = _proofFor(0);
        bytes32[] memory upper = new bytes32[](full.length - 1);
        for (uint256 i; i < upper.length; ++i) {
            upper[i] = full[i + 1];
        }
        assertTrue(drop.verifyLeaf(inner, upper));

        vm.warp(UNLOCK_AT);
        _expectInvalidProof(mallory, 10, inner, upper);
        _expectInvalidProof(alice, 0, inner, upper);
        _expectInvalidProof(alice, 10, inner, upper);

        // The sibling leaf from alice's proof of index 0, with the proof rebuilt around it: bob's leaf
        // of index 4 learned from someone else's calldata, sent by mallory.
        bytes32[] memory proofOfFour = _proofFor(4);
        assertTrue(drop.verifyLeaf(leaves[4], proofOfFour));
        _expectInvalidProof(mallory, 4, leaves[4], proofOfFour);

        _assertUnclaimed(drop, 0);
        _assertUnclaimed(drop, 4);
        _assertUnclaimed(drop, 10);

        // Bob himself is not affected by any of it.
        vm.prank(bob);
        drop.claim(4, leaves[4], proofOfFour);
        _assertRecord(drop, 4, bob, leaves[4], UNLOCK_AT);
    }

    /// @dev The reported lock-out, end to end: every way of taking index 0 with public data fails at the
    /// first and at the last second of the window, and alice's own claim goes through after them.
    function test_binding_squatterCannotLockTheClaimantOut() public {
        bytes32[] memory proof = _proofFor(0);
        bytes32[] memory empty = new bytes32[](0);
        uint256[2] memory times = [UNLOCK_AT, EXPIRES_AT - 1];

        for (uint256 t; t < times.length; ++t) {
            vm.warp(times[t]);
            _expectInvalidProof(mallory, 0, treeRoot, empty);
            _expectInvalidProof(mallory, 0, leaves[0], proof);
            _expectInvalidProof(mallory, 0, leaves[1], _proofFor(1));
            _expectInvalidProof(mallory, 0, keccak256(bytes.concat(keccak256(abi.encode(uint256(0), mallory)))), proof);
            _assertUnclaimed(drop, 0);
        }

        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        _assertRecord(drop, 0, alice, leaves[0], EXPIRES_AT - 1);
    }

    /// @dev Each of the eight accepted leaf forms claims for its own (index, claimant) and for nobody else.
    function test_binding_everyLeafFormClaimsForItsOwnPairOnly() public {
        for (uint256 encoding; encoding < ENCODINGS; ++encoding) {
            uint256 index = 100 + encoding;
            _redeployWithLeaf(2, encoding, index, alice);
            bytes32[] memory proof = _proofFor(2);
            assertTrue(drop.verifyLeaf(leaves[2], proof));

            vm.warp(UNLOCK_AT + encoding);
            _expectInvalidProof(mallory, index, leaves[2], proof);
            _expectInvalidProof(alice, index + 1, leaves[2], proof);
            _assertUnclaimed(drop, index);

            vm.expectEmit(true, true, true, true, address(drop));
            emit TimeLockMerkleDropH02.DropClaimed(2, index, alice, leaves[2], uint64(UNLOCK_AT + encoding));
            vm.prank(alice);
            drop.claim(index, leaves[2], proof);
            _assertRecord(drop, index, alice, leaves[2], UNLOCK_AT + encoding);
        }
    }

    function test_isBoundLeaf_acceptsExactlyTheEightForms() public view {
        bytes32[8] memory forms = [
            keccak256(bytes.concat(keccak256(abi.encode(uint256(5), alice)))),
            keccak256(bytes.concat(keccak256(abi.encode(alice, uint256(5))))),
            keccak256(bytes.concat(keccak256(abi.encodePacked(uint256(5), alice)))),
            keccak256(bytes.concat(keccak256(abi.encodePacked(alice, uint256(5))))),
            keccak256(abi.encode(uint256(5), alice)),
            keccak256(abi.encode(alice, uint256(5))),
            keccak256(abi.encodePacked(uint256(5), alice)),
            keccak256(abi.encodePacked(alice, uint256(5)))
        ];
        for (uint256 encoding; encoding < ENCODINGS; ++encoding) {
            assertEq(forms[encoding], _boundLeaf(encoding, 5, alice), "fixture encoding");
            assertTrue(drop.isBoundLeaf(forms[encoding], 5, alice), "own pair");
            assertFalse(drop.isBoundLeaf(forms[encoding], 6, alice), "another index");
            assertFalse(drop.isBoundLeaf(forms[encoding], 5, bob), "another claimant");
            assertFalse(drop.isBoundLeaf(forms[encoding], 0, address(0)), "zero pair");
            for (uint256 other; other < encoding; ++other) {
                assertTrue(forms[encoding] != forms[other], "forms are distinct");
            }
        }

        // Not leaves of (5, alice): other data, other widths, a third hash, the raw values.
        assertFalse(drop.isBoundLeaf(bytes32(0), 5, alice));
        assertFalse(drop.isBoundLeaf(bytes32(uint256(5)), 5, alice));
        assertFalse(drop.isBoundLeaf(bytes32(uint256(uint160(alice))), 5, alice));
        assertFalse(drop.isBoundLeaf(keccak256(abi.encode(alice)), 5, alice));
        assertFalse(drop.isBoundLeaf(keccak256(abi.encode(uint256(5))), 5, alice));
        assertFalse(drop.isBoundLeaf(keccak256(abi.encode(uint8(2), uint256(5), alice)), 5, alice));
        assertFalse(drop.isBoundLeaf(keccak256(abi.encodePacked(uint64(5), alice)), 5, alice));
        assertFalse(drop.isBoundLeaf(keccak256(bytes.concat(keccak256(bytes.concat(forms[4])))), 5, alice));
        assertFalse(drop.isBoundLeaf(treeRoot, 5, alice));
    }

    /// @dev README, "Leaf encoding": the two field orders hash the same bytes for two different pairs
    /// only when the other caller's address is, as a number, the leaf's index. Pinned here so the limit
    /// is explicit: bob's leaf of index 5, built claimant first, also reads as the leaf of index
    /// uint160(bob) for the account at address 0x…05, which is a precompile and sends no transactions.
    function test_property_fieldOrdersCoincideOnlyForAnAddressEqualToAnIndex() public view {
        bytes32 leaf = keccak256(abi.encode(bob, uint256(5)));
        assertTrue(drop.isBoundLeaf(leaf, 5, bob));
        assertTrue(drop.isBoundLeaf(leaf, uint256(uint160(bob)), address(5)));
        // Never for bob's own index 5 from any other account, so bob cannot be locked out by it.
        assertFalse(drop.isBoundLeaf(leaf, 5, address(5)));
        assertFalse(drop.isBoundLeaf(leaf, 5, mallory));
    }

    // ─────────────────────────────────────────────────── fuzz ───────────────────────────────────────────────────

    function testFuzz_claim_revertsAnyTimeBeforeUnlock(uint256 timestamp, uint256 position) public {
        timestamp = bound(timestamp, 0, UNLOCK_AT - 1);
        position = bound(position, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        vm.prank(leafClaimants[position]);
        drop.claim(leafIndexes[position], leaves[position], proof);
        _assertUnclaimed(drop, leafIndexes[position]);
    }

    function testFuzz_claim_revertsAnyTimeFromExpiry(uint256 timestamp, uint256 position) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint256).max);
        position = bound(position, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        vm.prank(leafClaimants[position]);
        drop.claim(leafIndexes[position], leaves[position], proof);
        _assertUnclaimed(drop, leafIndexes[position]);
    }

    function testFuzz_claim_succeedsAnyTimeInsideTheWindow(
        uint256 timestamp,
        uint256 index,
        uint256 position,
        address claimant,
        uint256 encoding
    ) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        position = bound(position, 0, LEAF_COUNT - 1);
        _redeployWithLeaf(position, bound(encoding, 0, ENCODINGS - 1), index, claimant);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(timestamp);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.DropClaimed(2, index, claimant, leaves[position], uint64(timestamp));
        vm.prank(claimant);
        drop.claim(index, leaves[position], proof);

        assertTrue(drop.isClaimed(index));
        _assertRecord(drop, index, claimant, leaves[position], timestamp);
        assertEq(_bitmapWord(index >> 8), uint256(1) << (index & 0xff), "exactly one bit set");
    }

    function testFuzz_claim_duplicateAlwaysReverts(
        uint256 index,
        uint256 firstTime,
        uint256 secondTime,
        uint256 firstPosition,
        uint256 secondPosition,
        address first,
        address second
    ) public {
        firstTime = bound(firstTime, UNLOCK_AT, EXPIRES_AT - 1);
        secondTime = bound(secondTime, firstTime, EXPIRES_AT - 1);
        firstPosition = bound(firstPosition, 0, LEAF_COUNT - 1);
        secondPosition = bound(secondPosition, 0, LEAF_COUNT - 1);
        _redeployWithLeaf(firstPosition, 0, index, first);

        vm.warp(firstTime);
        _claim(firstPosition);

        bytes32[] memory proof = _proofFor(secondPosition);
        vm.warp(secondTime);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(second);
        drop.claim(index, leaves[secondPosition], proof);

        _assertRecord(drop, index, first, leaves[firstPosition], firstTime);
    }

    function testFuzz_claim_indexesAreIndependent(uint256 a, uint256 b, address first, address second) public {
        vm.assume(a != b);
        _setLeaf(1, 0, a, first);
        _redeployWithLeaf(2, 0, b, second);

        vm.warp(UNLOCK_AT + 1);
        _claim(1);

        assertTrue(drop.isClaimed(a));
        _assertUnclaimed(drop, b);

        vm.warp(UNLOCK_AT + 2);
        _claim(2);

        _assertRecord(drop, a, first, leaves[1], UNLOCK_AT + 1);
        _assertRecord(drop, b, second, leaves[2], UNLOCK_AT + 2);
    }

    function testFuzz_claim_revertsOnInvalidProof(
        uint256 index,
        bytes32 leaf,
        bytes32[] calldata proof,
        uint256 timestamp
    ) public {
        vm.assume(!MerkleProof.verify(proof, treeRoot, leaf));
        vm.warp(bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1));
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(index, leaf, proof);
        _assertUnclaimed(drop, index);
    }

    function testFuzz_claim_revertsWhenOneProofBitIsFlipped(uint256 position, uint256 element, uint8 bit) public {
        position = bound(position, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proofFor(position);
        element = bound(element, 0, proof.length - 1);
        proof[element] = bytes32(uint256(proof[element]) ^ (uint256(1) << bit));

        vm.warp(UNLOCK_AT);
        _expectInvalidProof(leafClaimants[position], leafIndexes[position], leaves[position], proof);
    }

    /// @dev A valid leaf and proof, sent by anyone but the leaf's claimant, in any of the eight forms.
    function testFuzz_claim_revertsForAnyOtherCaller(
        uint256 position,
        uint256 encoding,
        uint256 index,
        address claimant,
        address caller,
        uint256 timestamp
    ) public {
        vm.assume(caller != claimant);
        position = bound(position, 0, LEAF_COUNT - 1);
        _redeployWithLeaf(position, bound(encoding, 0, ENCODINGS - 1), index, claimant);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1));
        _expectInvalidProof(caller, index, leaves[position], proof);
        _assertUnclaimed(drop, index);

        // The claimant is not affected by the attempt.
        vm.prank(claimant);
        drop.claim(index, leaves[position], proof);
        _assertRecord(drop, index, claimant, leaves[position], block.timestamp);
    }

    /// @dev A valid leaf and proof, sent by the leaf's claimant for any index but the leaf's.
    function testFuzz_claim_revertsForAnyOtherIndex(
        uint256 position,
        uint256 encoding,
        uint256 index,
        uint256 otherIndex,
        address claimant
    ) public {
        vm.assume(otherIndex != index);
        position = bound(position, 0, LEAF_COUNT - 1);
        _redeployWithLeaf(position, bound(encoding, 0, ENCODINGS - 1), index, claimant);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(UNLOCK_AT);
        _expectInvalidProof(claimant, otherIndex, leaves[position], proof);
        _assertUnclaimed(drop, otherIndex);
    }

    /// @dev The root with an empty proof, and every node of every proof, for any index and caller.
    function testFuzz_claim_nodesOfTheTreeRecordNothing(uint256 index, address caller, uint256 position) public {
        position = bound(position, 0, LEAF_COUNT - 1);
        vm.assume(index != leafIndexes[position] || caller != leafClaimants[position]);
        bytes32[] memory proof = _proofFor(position);
        vm.warp(UNLOCK_AT);

        _expectInvalidProof(caller, index, treeRoot, new bytes32[](0));
        _expectInvalidProof(caller, index, leaves[position], proof);

        // Walk up the proof: each inner node verifies with what is left of the proof, and is refused.
        bytes32 node = leaves[position];
        for (uint256 depth; depth < proof.length; ++depth) {
            node = MerkleTreeLib.hashPair(node, proof[depth]);
            bytes32[] memory rest = new bytes32[](proof.length - depth - 1);
            for (uint256 i; i < rest.length; ++i) {
                rest[i] = proof[depth + 1 + i];
            }
            assertTrue(drop.verifyLeaf(node, rest), "inner node verifies");
            _expectInvalidProof(caller, index, node, rest);
        }
        _assertUnclaimed(drop, index);
    }

    /// @dev A leaf of (index, claimant) is a leaf of no other pair. The one excluded case is the one
    /// `test_property_fieldOrdersCoincideOnlyForAnAddressEqualToAnIndex` pins: another caller whose
    /// address is made of the index's own bytes (its low or its high 20 bytes).
    function testFuzz_isBoundLeaf_onlyForItsOwnPair(
        uint256 encoding,
        uint256 index,
        address claimant,
        uint256 otherIndex,
        address other
    ) public view {
        bytes32 leaf = _boundLeaf(bound(encoding, 0, ENCODINGS - 1), index, claimant);
        assertTrue(drop.isBoundLeaf(leaf, index, claimant));

        vm.assume(otherIndex != index || other != claimant);
        vm.assume(other != address(uint160(index)) && other != address(bytes20(bytes32(index))));
        assertFalse(drop.isBoundLeaf(leaf, otherIndex, other));
    }

    function testFuzz_verifyLeaf_matchesOpenZeppelin(bytes32 leaf, bytes32[] calldata proof) public view {
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.verify(proof, treeRoot, leaf));
    }
}
