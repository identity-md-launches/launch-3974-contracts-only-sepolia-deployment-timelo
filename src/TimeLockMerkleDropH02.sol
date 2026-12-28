// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title TimeLockMerkleDropH02
/// @notice Hour 02 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
/// "Hour 02 — Shepard Ascending: Twelve Semitones Without a Ceiling".
///
/// A non-token, time-locked Merkle claim vault. During one fixed 24-hour window anyone who presents a
/// node of the tree committed to by `MERKLE_ROOT` records a claim for an index. A claim transfers
/// nothing: it marks the index in a bitmap, stores who claimed it, with which leaf and when, and emits
/// `DropClaimed`. The contract mints no token, charges no fee, cannot be paused and cannot be upgraded.
///
/// @dev Every parameter is a compile-time constant, so the constructor takes no arguments and never
/// reads `block.timestamp`: the contract can be deployed before, during or after the window.
///
/// The only privileged action is `sweepAfterExpiry`, which lets `OWNER` move whatever native ETH the
/// contract holds once the window has closed. `OWNER` is a constant and cannot be changed or renounced.
///
/// Trust model of `claim` (see README, "Security notes"): the caller supplies the leaf hash itself, so
/// the contract proves only that `leaf` is a node of the committed tree. It does NOT bind the leaf to
/// `index` or to `msg.sender`. Whatever meaning a claim has must come from how the tree was built and
/// from how the published records are read.
contract TimeLockMerkleDropH02 is ReentrancyGuard {
    // ─────────────────────────────────────────────── constants ───────────────────────────────────────────────

    /// @notice Which of the 24 hourly drops this contract is.
    uint8 public constant DROP_HOUR = 2;

    /// @notice First second at which `claim` succeeds: 2026-12-30T19:00:00Z.
    uint256 public constant UNLOCK_AT = 1_798_657_200;

    /// @notice First second at which `claim` no longer succeeds and `sweepAfterExpiry` does:
    /// 2026-12-31T19:00:00Z, exactly 86 400 seconds after `UNLOCK_AT`.
    uint256 public constant EXPIRES_AT = 1_798_743_600;

    /// @notice Root of the Merkle tree whose nodes can be claimed.
    bytes32 public constant MERKLE_ROOT = 0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923;

    /// @notice The launch owner: the only account that may call `sweepAfterExpiry`.
    address public constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    string private constant SYMBOL = "TLMD02";

    // ──────────────────────────────────────────────── storage ────────────────────────────────────────────────

    /// @dev What `claimRecord` returns for a claimed index. `claimant` and `claimedAt` share one slot.
    struct ClaimRecord {
        address claimant;
        uint64 claimedAt;
        bytes32 leaf;
    }

    /// @dev Packed claim bitmap: bit `index % 256` of word `index / 256` is set once `index` is claimed.
    mapping(uint256 wordIndex => uint256 word) private _claimedBitmap;

    mapping(uint256 index => ClaimRecord record) private _claimRecords;

    // ───────────────────────────────────────────── events & errors ───────────────────────────────────────────

    /// @notice Emitted once per index, when it is claimed.
    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );

    /// @notice Emitted when native ETH is sent to the contract with empty calldata.
    event EthReceived(address indexed from, uint256 amount);

    /// @notice Emitted when the owner sweeps the contract's ETH balance after expiry.
    event SweptAfterExpiry(address indexed to, uint256 amount);

    /// @notice `claim` was called before `UNLOCK_AT`.
    error NotYetUnlocked();
    /// @notice `claim` was called at or after `EXPIRES_AT`.
    error DropExpired();
    /// @notice The index has already been claimed.
    error AlreadyClaimed();
    /// @notice `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` is false.
    error InvalidProof();
    /// @notice The caller of `sweepAfterExpiry` is not `OWNER`.
    error NotOwner();
    /// @notice `sweepAfterExpiry` was called before `EXPIRES_AT`.
    error NotExpired();
    /// @notice The sweep recipient is the zero address or this contract.
    error InvalidRecipient();
    /// @notice The contract holds no ETH to sweep.
    error NothingToSweep();
    /// @notice The sweep recipient did not accept the ETH.
    error SweepFailed();

    // ──────────────────────────────────────────────── receive ────────────────────────────────────────────────

    /// @notice Accepts optional native ETH. Nothing pays it out to claimants: it stays here until
    /// `OWNER` sweeps it after expiry. Calls with calldata that match no function revert.
    receive() external payable {
        emit EthReceived(msg.sender, msg.value);
    }

    // ───────────────────────────────────────────────── views ─────────────────────────────────────────────────

    /// @notice Short identifier of this drop. The contract is not a token.
    function symbol() external pure returns (string memory) {
        return SYMBOL;
    }

    /// @notice Always zero: the contract mints and holds no token of its own.
    function totalSupply() external pure returns (uint256) {
        return 0;
    }

    /// @notice The account allowed to call `sweepAfterExpiry`. Fixed for the life of the contract.
    function owner() external pure returns (address) {
        return OWNER;
    }

    /// @notice True from `UNLOCK_AT` (inclusive) to `EXPIRES_AT` (exclusive).
    function isWindowOpen() external view returns (bool) {
        return block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT;
    }

    /// @notice Whether `index` has been claimed.
    function isClaimed(uint256 index) public view returns (bool) {
        return _claimedBitmap[index >> 8] & (uint256(1) << (index & 0xff)) != 0;
    }

    /// @notice Who claimed `index`, with which leaf and when. All zero while the index is unclaimed.
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt) {
        ClaimRecord storage record = _claimRecords[index];
        return (record.claimant, record.leaf, record.claimedAt);
    }

    /// @notice Whether `proof` proves `leaf` against `MERKLE_ROOT`, by OpenZeppelin's sorted-pair rule.
    /// @dev True for every node of the tree, the root itself (with an empty proof) included.
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) public pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }

    // ───────────────────────────────────────────────── claim ─────────────────────────────────────────────────

    /// @notice Records the caller's claim of `index` with `leaf`.
    /// @dev Checks run in this order: `NotYetUnlocked`, `DropExpired`, `AlreadyClaimed`, `InvalidProof`.
    /// Makes no external call and moves no value.
    /// @param index The index to mark as claimed. Any `uint256`; each can be claimed once.
    /// @param leaf The leaf hash, exactly as it sits in the tree (it is not hashed again here).
    /// @param proof Sibling hashes from the leaf up to `MERKLE_ROOT`.
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();
        if (isClaimed(index)) revert AlreadyClaimed();
        if (!MerkleProof.verify(proof, MERKLE_ROOT, leaf)) revert InvalidProof();

        // Casting to uint64 is safe: inside the window block.timestamp < EXPIRES_AT < 2**64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitmap[index >> 8] |= uint256(1) << (index & 0xff);
        _claimRecords[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});

        // No external call is made anywhere in this function, so there is nothing to reenter from.
        // forge-lint: disable-next-line(reentrancy-events)
        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    // ───────────────────────────────────────────────── sweep ─────────────────────────────────────────────────

    /// @notice Sends the contract's whole native ETH balance to `to`. Only `OWNER`, only once
    /// `block.timestamp >= EXPIRES_AT`.
    /// @dev Checks run in this order: reentrancy, `NotOwner`, `NotExpired`, `InvalidRecipient`,
    /// `NothingToSweep`; a recipient that rejects the ETH reverts the whole call with `SweepFailed`.
    function sweepAfterExpiry(address payable to) external nonReentrant {
        if (msg.sender != OWNER) revert NotOwner();
        if (block.timestamp < EXPIRES_AT) revert NotExpired();
        if (to == address(0) || to == address(this)) revert InvalidRecipient();

        uint256 amount = address(this).balance;
        if (amount == 0) revert NothingToSweep();

        emit SweptAfterExpiry(to, amount);

        // The whole balance goes out in one call, behind `nonReentrant`, with no state left to settle.
        // forge-lint: disable-next-line(reentrancy-eth)
        (bool sent,) = to.call{value: amount}("");
        if (!sent) revert SweepFailed();
    }
}
