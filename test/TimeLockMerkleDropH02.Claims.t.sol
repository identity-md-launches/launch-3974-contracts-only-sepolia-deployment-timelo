// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";

/// @notice Claim behaviour with real multi-level proofs: the production runtime with only `MERKLE_ROOT`
/// swapped for the root of a seven-leaf test tree (see `DropFixture`).
contract TimeLockMerkleDropH02ClaimsTest is DropFixture {
    TimeLockMerkleDropH02 internal drop;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    /// @dev Storage slot of the private claim bitmap: slot 0 is ReentrancyGuard's status.
    uint256 internal constant BITMAP_SLOT = 1;

    function setUp() public {
        _buildTree();
        drop = _deployWithRoot(treeRoot);
    }

    function _claim(address claimant, uint256 index, uint256 position) internal {
        bytes32[] memory proof = _proofFor(position);
        vm.prank(claimant);
        drop.claim(index, leaves[position], proof);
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
        }
        // Leaves 0..5 sit three levels deep; leaf 6 has no sibling on the lowest level and moves up once.
        assertEq(_proofFor(0).length, 3);
        assertEq(_proofFor(6).length, 2);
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
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_everyLeafCanBeClaimedOnce() public {
        for (uint256 i; i < LEAF_COUNT; ++i) {
            vm.warp(UNLOCK_AT + i * 1 hours);
            address claimant = address(uint160(0xC0FFEE + i));
            _claim(claimant, i, i);
            assertTrue(drop.isClaimed(i));
            _assertRecord(drop, i, claimant, leaves[i], UNLOCK_AT + i * 1 hours);
        }
        _assertUnclaimed(drop, LEAF_COUNT);
    }

    // ────────────────────────────────────────────── duplicates ──────────────────────────────────────────────

    function test_claim_revertsOnDuplicateBySameCaller() public {
        vm.warp(UNLOCK_AT);
        _claim(alice, 3, 3);

        bytes32[] memory proof = _proofFor(3);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(alice);
        drop.claim(3, leaves[3], proof);
    }

    function test_claim_revertsOnDuplicateByAnotherCallerAndLeaf() public {
        vm.warp(UNLOCK_AT);
        _claim(alice, 3, 3);

        // Another caller, another valid leaf, later in the window: the index is still taken.
        bytes32[] memory proof = _proofFor(4);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(3, leaves[4], proof);

        _assertRecord(drop, 3, alice, leaves[3], UNLOCK_AT);
    }

    // ───────────────────────────────────────────── invalid proofs ─────────────────────────────────────────────

    function test_claim_revertsOnWrongLeaf() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, keccak256("not in the tree"), proof);
        _assertUnclaimed(drop, 0);
    }

    function test_claim_revertsOnProofOfAnotherLeaf() public {
        bytes32[] memory proof = _proofFor(2);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_revertsOnTamperedProof() public {
        bytes32[] memory proof = _proofFor(0);
        proof[1] = bytes32(uint256(proof[1]) ^ 1);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_revertsOnTruncatedAndPaddedProofs() public {
        bytes32[] memory full = _proofFor(0);
        vm.warp(UNLOCK_AT);

        bytes32[] memory truncated = new bytes32[](full.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = full[i];
        }
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, leaves[0], truncated);

        bytes32[] memory padded = new bytes32[](full.length + 1);
        for (uint256 i; i < full.length; ++i) {
            padded[i] = full[i];
        }
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, leaves[0], padded);

        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, leaves[0], new bytes32[](0));

        _assertUnclaimed(drop, 0);
    }

    function test_claim_productionRootIsNotALeafOfTheTestTree() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(0, PRODUCTION_ROOT, new bytes32[](0));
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
        _claim(alice, 0, 0);

        bytes32[] memory proof = _proofFor(0);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        drop.claim(0, leaves[0], proof);
    }

    function test_claim_alreadyClaimedComesBeforeInvalidProof() public {
        vm.warp(UNLOCK_AT);
        _claim(alice, 0, 0);

        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        drop.claim(0, bytes32(0), new bytes32[](0));
    }

    // ───────────────────────────────────────────── the packed bitmap ─────────────────────────────────────────────

    function _bitmapWord(uint256 wordIndex) internal view returns (uint256) {
        return uint256(vm.load(address(drop), keccak256(abi.encode(wordIndex, BITMAP_SLOT))));
    }

    function test_claim_packs256IndexesPerStorageWord() public {
        vm.warp(UNLOCK_AT);
        _claim(alice, 0, 0);
        assertEq(_bitmapWord(0), 1);
        _claim(alice, 1, 1);
        assertEq(_bitmapWord(0), 3);
        _claim(alice, 255, 2);
        assertEq(_bitmapWord(0), 3 | (uint256(1) << 255));
        assertEq(_bitmapWord(1), 0);
        _claim(alice, 256, 3);
        assertEq(_bitmapWord(1), 1);
        _claim(alice, 257, 4);
        assertEq(_bitmapWord(1), 3);
        _claim(alice, type(uint256).max, 5);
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

    // ───────────────────────────── documented properties of the requested interface ─────────────────────────────

    /// @dev README, "Security notes": the leaf is passed in as a hash, so nothing on chain ties it to the
    /// index or to the caller. One valid leaf and proof can be presented for any unclaimed index, by
    /// anyone who has seen them. These tests pin that behaviour so that nobody relies on the opposite.
    function test_property_leafIsNotBoundToIndexOrCaller() public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);

        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        vm.prank(bob);
        drop.claim(999, leaves[0], proof);

        _assertRecord(drop, 0, alice, leaves[0], UNLOCK_AT);
        _assertRecord(drop, 999, bob, leaves[0], UNLOCK_AT);
    }

    /// @dev For the same reason every inner node of the tree, and the root with an empty proof, verify.
    function test_property_innerNodesAndTheRootVerify() public {
        bytes32 inner = MerkleTreeLib.hashPair(leaves[0], leaves[1]);
        bytes32[] memory full = _proofFor(0);
        bytes32[] memory upper = new bytes32[](full.length - 1);
        for (uint256 i; i < upper.length; ++i) {
            upper[i] = full[i + 1];
        }
        assertTrue(drop.verifyLeaf(inner, upper));
        assertTrue(drop.verifyLeaf(treeRoot, new bytes32[](0)));

        vm.warp(UNLOCK_AT);
        drop.claim(10, inner, upper);
        drop.claim(11, treeRoot, new bytes32[](0));
        assertTrue(drop.isClaimed(10));
        assertTrue(drop.isClaimed(11));
    }

    // ─────────────────────────────────────────────────── fuzz ───────────────────────────────────────────────────

    function testFuzz_claim_revertsAnyTimeBeforeUnlock(uint256 timestamp, uint256 index, uint256 position) public {
        timestamp = bound(timestamp, 0, UNLOCK_AT - 1);
        position = bound(position, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        drop.claim(index, leaves[position], proof);
        _assertUnclaimed(drop, index);
    }

    function testFuzz_claim_revertsAnyTimeFromExpiry(uint256 timestamp, uint256 index, uint256 position) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint256).max);
        position = bound(position, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = _proofFor(position);

        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        drop.claim(index, leaves[position], proof);
        _assertUnclaimed(drop, index);
    }

    function testFuzz_claim_succeedsAnyTimeInsideTheWindow(
        uint256 timestamp,
        uint256 index,
        uint256 position,
        address claimant
    ) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        position = bound(position, 0, LEAF_COUNT - 1);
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

        vm.warp(firstTime);
        _claim(first, index, firstPosition);

        bytes32[] memory proof = _proofFor(secondPosition);
        vm.warp(secondTime);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(second);
        drop.claim(index, leaves[secondPosition], proof);

        _assertRecord(drop, index, first, leaves[firstPosition], firstTime);
    }

    function testFuzz_claim_indexesAreIndependent(uint256 a, uint256 b, address first, address second) public {
        vm.assume(a != b);
        vm.warp(UNLOCK_AT + 1);
        _claim(first, a, 1);

        assertTrue(drop.isClaimed(a));
        _assertUnclaimed(drop, b);

        vm.warp(UNLOCK_AT + 2);
        _claim(second, b, 2);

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
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(position, leaves[position], proof);
    }

    function testFuzz_verifyLeaf_matchesOpenZeppelin(bytes32 leaf, bytes32[] calldata proof) public view {
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.verify(proof, treeRoot, leaf));
    }
}
