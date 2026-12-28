// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Test-only Merkle tree builder that follows OpenZeppelin's `MerkleProof` convention: a parent
/// is the keccak256 of its two children in sorted order. A node without a sibling moves up unchanged.
library MerkleTreeLib {
    function root(bytes32[] memory leaves) internal pure returns (bytes32) {
        require(leaves.length > 0, "empty tree");
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            layer = _parentLayer(layer);
        }
        return layer[0];
    }

    function proof(bytes32[] memory leaves, uint256 position) internal pure returns (bytes32[] memory out) {
        require(position < leaves.length, "no such leaf");
        bytes32[] memory siblings = new bytes32[](256);
        uint256 count;
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            uint256 sibling = position ^ 1;
            if (sibling < layer.length) {
                siblings[count++] = layer[sibling];
            }
            layer = _parentLayer(layer);
            position >>= 1;
        }
        out = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            out[i] = siblings[i];
        }
    }

    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function _parentLayer(bytes32[] memory layer) private pure returns (bytes32[] memory parents) {
        uint256 length = layer.length;
        parents = new bytes32[]((length + 1) / 2);
        for (uint256 i; i < length; i += 2) {
            parents[i / 2] = i + 1 < length ? hashPair(layer[i], layer[i + 1]) : layer[i];
        }
    }
}
