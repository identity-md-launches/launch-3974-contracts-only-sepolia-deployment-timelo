// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";

/// @notice The check to make on the production tree before launch, and proof that it is enough.
///
/// NOT TESTED HERE: that `MERKLE_ROOT` is the root of a tree these rules accept. Its leaves and proofs are
/// not in this repository and only the publisher has them. For one real entry, `_isClaimable` on
/// `_deployProduction()` answers it. These tests show that its answer is exactly what `claim` will do, and
/// that it says no for the ways a tree is usually built wrong.
contract TimeLockMerkleDropH02TreeTest is DropFixture {
    /// @dev The README's pre-launch check, by the contract's own views.
    function _isClaimable(TimeLockMerkleDropH02 drop, uint256 index, address who, bytes32 leaf, bytes32[] memory proof)
        internal
        view
        returns (bool)
    {
        return drop.verifyLeaf(leaf, proof) && drop.isBoundLeaf(leaf, index, who);
    }

    /// @dev Claims at the first second of the window and requires the result the check gave beforehand.
    function _claimAsPredicted(
        TimeLockMerkleDropH02 drop,
        uint256 index,
        address who,
        bytes32 leaf,
        bytes32[] memory proof
    ) internal returns (bool claimable) {
        vm.warp(UNLOCK_AT - 2 days);
        claimable = _isClaimable(drop, index, who, leaf, proof);
        vm.warp(UNLOCK_AT);
        if (!claimable) vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(who);
        drop.claim(index, leaf, proof);
        assertEq(drop.isClaimed(index), claimable, "the check and the claim disagree");
    }

    function _single(bytes32 node) internal pure returns (bytes32[] memory proof) {
        proof = new bytes32[](1);
        proof[0] = node;
    }

    /// @dev Whatever is right or wrong about an entry, the check made before the window predicts the claim.
    function testFuzz_prelaunchCheck_predictsTheClaim(
        uint256 position,
        uint256 encoding,
        uint256 index,
        address claimant,
        bool wrongIndex,
        bool wrongCaller,
        bool wrongProof
    ) public {
        _buildTree();
        position = bound(position, 0, LEAF_COUNT - 1);
        index = bound(index, 0, type(uint64).max);
        // Addresses that are not themselves counter values: the documented overlap of the two field orders is
        // pinned in `test_property_fieldOrdersCoincideOnlyForAnAddressEqualToAnIndex`.
        claimant = address(uint160(bound(uint160(claimant), uint256(1) << 65, type(uint160).max)));
        _setLeaf(position, bound(encoding, 0, ENCODINGS - 1), index, claimant);
        TimeLockMerkleDropH02 drop = _deployWithRoot(treeRoot);
        bytes32[] memory proof = _proofFor(position);
        if (wrongProof) proof[0] ^= bytes32(uint256(1));

        bool claimable = _claimAsPredicted(
            drop,
            wrongIndex ? index + 1 : index,
            wrongCaller ? address(uint160(claimant) ^ 1) : claimant,
            leaves[position],
            proof
        );
        assertEq(claimable, !wrongIndex && !wrongCaller && !wrongProof, "claimable only when nothing is wrong");
    }

    /// @dev A tree whose parents hash their children in position order, not sorted (merkletreejs without
    /// `sortPairs`). The check says no for its entries, and yes for the same leaves in a sorted tree.
    function test_prelaunchCheck_catchesATreeWithoutSortedPairs() public {
        bytes32 left = _boundLeaf(0, 0, alice);
        bytes32 right = _boundLeaf(0, 1, bob);
        // The two orders give one root when the leaves happen to be sorted, so put the larger one first.
        bytes32 unsorted =
            left > right ? keccak256(abi.encodePacked(left, right)) : keccak256(abi.encodePacked(right, left));
        TimeLockMerkleDropH02 drop = _deployWithRoot(unsorted);
        assertFalse(_claimAsPredicted(drop, 0, alice, left, _single(right)));
        assertFalse(_claimAsPredicted(drop, 1, bob, right, _single(left)));

        drop = _deployWithRoot(MerkleTreeLib.hashPair(left, right));
        assertTrue(_claimAsPredicted(drop, 0, alice, left, _single(right)));
        assertTrue(_claimAsPredicted(drop, 1, bob, right, _single(left)));
    }

    /// @dev A sorted tree whose leaves carry more, or less, than (index, claimant). `verifyLeaf` alone is
    /// true for them, so it is not the whole check: the leaf's own account cannot claim.
    function test_prelaunchCheck_catchesLeavesInAnotherForm() public {
        bytes32[5] memory foreign = [
            keccak256(bytes.concat(keccak256(abi.encode(uint256(0), alice, uint256(1 ether))))),
            keccak256(abi.encodePacked(uint8(2), uint256(0), alice)),
            keccak256(abi.encodePacked(uint32(0), alice)),
            keccak256(abi.encodePacked(alice)),
            keccak256("0")
        ];
        bytes32 sibling = _boundLeaf(0, 1, bob);
        for (uint256 i; i < foreign.length; ++i) {
            TimeLockMerkleDropH02 drop = _deployWithRoot(MerkleTreeLib.hashPair(foreign[i], sibling));
            assertTrue(drop.verifyLeaf(foreign[i], _single(sibling)), "in the tree");
            assertFalse(_claimAsPredicted(drop, 0, alice, foreign[i], _single(sibling)));
            // Its neighbour, in an accepted form, is not affected.
            assertTrue(_claimAsPredicted(drop, 1, bob, sibling, _single(foreign[i])));
        }
    }
}
