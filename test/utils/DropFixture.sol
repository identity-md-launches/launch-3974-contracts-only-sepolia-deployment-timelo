// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH02} from "../../src/TimeLockMerkleDropH02.sol";
import {MerkleTreeLib} from "./MerkleTreeLib.sol";

/// @notice Shared set-up for the drop's tests.
///
/// The production `MERKLE_ROOT` is a constant and the leaves behind it are not part of this repository,
/// so no proof against it can be built here. Tests that need a successful claim therefore run the
/// production runtime bytecode with one change only: every occurrence of the 32-byte production root is
/// replaced by the root of a small test tree (`_deployWithRoot`). Everything else, every opcode and
/// every other constant, is the code that gets deployed.
abstract contract DropFixture is Test {
    uint256 internal constant UNLOCK_AT = 1_798_657_200;
    uint256 internal constant EXPIRES_AT = 1_798_743_600;
    bytes32 internal constant PRODUCTION_ROOT = 0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    /// @dev Seven leaves: an odd count, so the tree has a node without a sibling and proofs of two lengths.
    uint256 internal constant LEAF_COUNT = 7;

    /// @dev Number of leaf forms the drop accepts for one (index, claimant); see `_boundLeaf`.
    uint256 internal constant ENCODINGS = 8;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    /// @dev `leaves[p]` is the leaf of index `leafIndexes[p]` for the account `leafClaimants[p]`.
    bytes32[] internal leaves;
    uint256[] internal leafIndexes;
    address[] internal leafClaimants;
    bytes32 internal treeRoot;

    /// @dev Position p holds the leaf of index p, in OpenZeppelin's standard form (encoding 0).
    /// Alice owns indexes 0..3 and bob 4..6.
    function _buildTree() internal {
        delete leaves;
        delete leafIndexes;
        delete leafClaimants;
        for (uint256 i; i < LEAF_COUNT; ++i) {
            address claimant = i < 4 ? alice : bob;
            leaves.push(_boundLeaf(0, i, claimant));
            leafIndexes.push(i);
            leafClaimants.push(claimant);
        }
        treeRoot = MerkleTreeLib.root(leaves);
    }

    /// @dev Replaces the leaf at `position` with the leaf of (`index`, `claimant`) and recomputes the root.
    function _setLeaf(uint256 position, uint256 encoding, uint256 index, address claimant) internal {
        leaves[position] = _boundLeaf(encoding, index, claimant);
        leafIndexes[position] = index;
        leafClaimants[position] = claimant;
        treeRoot = MerkleTreeLib.root(leaves);
    }

    /// @dev The eight leaf forms of one (index, claimant), written out independently of the contract.
    /// 0..3 hash twice, 4..7 once; within each group: abi.encode(index, claimant),
    /// abi.encode(claimant, index), abi.encodePacked(index, claimant), abi.encodePacked(claimant, index).
    /// Encoding 0 is the leaf of `StandardMerkleTree.of(values, ["uint256", "address"])`.
    function _boundLeaf(uint256 encoding, uint256 index, address claimant) internal pure returns (bytes32) {
        require(encoding < ENCODINGS, "no such encoding");
        uint256 form = encoding % 4;
        bytes memory preimage;
        if (form == 0) preimage = abi.encode(index, claimant);
        else if (form == 1) preimage = abi.encode(claimant, index);
        else if (form == 2) preimage = abi.encodePacked(index, claimant);
        else preimage = abi.encodePacked(claimant, index);
        bytes32 once = keccak256(preimage);
        return encoding < 4 ? keccak256(bytes.concat(once)) : once;
    }

    function _proofFor(uint256 position) internal view returns (bytes32[] memory) {
        return MerkleTreeLib.proof(leaves, position);
    }

    /// @dev The contract exactly as it is deployed.
    function _deployProduction() internal returns (TimeLockMerkleDropH02) {
        return new TimeLockMerkleDropH02();
    }

    /// @dev The production runtime with `MERKLE_ROOT` swapped for `root`, at a normally deployed address.
    function _deployWithRoot(bytes32 root) internal returns (TimeLockMerkleDropH02 drop) {
        drop = new TimeLockMerkleDropH02();
        (bytes memory patched, uint256 replaced) = _replaceWord(address(drop).code, PRODUCTION_ROOT, root);
        assertGt(replaced, 0, "production root not found in runtime");
        vm.etch(address(drop), patched);
        assertEq(drop.MERKLE_ROOT(), root, "root not patched");
    }

    function _replaceWord(bytes memory code, bytes32 from, bytes32 to)
        internal
        pure
        returns (bytes memory out, uint256 replaced)
    {
        out = bytes.concat(code);
        uint256 i;
        while (i + 32 <= out.length) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(out, 32), i))
            }
            if (word == from) {
                assembly ("memory-safe") {
                    mstore(add(add(out, 32), i), to)
                }
                ++replaced;
                i += 32;
            } else {
                ++i;
            }
        }
    }

    function _assertRecord(
        TimeLockMerkleDropH02 drop,
        uint256 index,
        address expectedClaimant,
        bytes32 expectedLeaf,
        uint256 expectedClaimedAt
    ) internal view {
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(claimant, expectedClaimant, "claimant");
        assertEq(leaf, expectedLeaf, "leaf");
        assertEq(uint256(claimedAt), expectedClaimedAt, "claimedAt");
    }

    function _assertUnclaimed(TimeLockMerkleDropH02 drop, uint256 index) internal view {
        assertFalse(drop.isClaimed(index), "should be unclaimed");
        _assertRecord(drop, index, address(0), bytes32(0), 0);
    }
}
