// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH02} from "../../src/TimeLockMerkleDropH02.sol";
import {MerkleTreeLib} from "./MerkleTreeLib.sol";

/// @notice Shared set-up for the drop's tests.
///
/// The production `MERKLE_ROOT` is a constant and the leaves behind it are not part of this repository,
/// so no multi-level proof against it can be built here. Tests that need real proofs therefore run the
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

    bytes32[] internal leaves;
    bytes32 internal treeRoot;

    function _buildTree() internal {
        delete leaves;
        for (uint256 i; i < LEAF_COUNT; ++i) {
            leaves.push(_leafFor(i));
        }
        treeRoot = MerkleTreeLib.root(leaves);
    }

    /// @dev A double-hashed leaf in the style of OpenZeppelin's standard trees.
    function _leafFor(uint256 position) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(uint8(2), position, "simsanta hour 02 test leaf"))));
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
