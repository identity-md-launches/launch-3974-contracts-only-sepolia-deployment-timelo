// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";

/// @dev Drives the drop through time with claims, deposits and sweep attempts, and checks every result
/// against a plain model of the brief. Each action predicts the outcome before it calls the contract.
contract DropHandler is Test {
    uint256 internal constant UNLOCK_AT = 1_798_657_200;
    uint256 internal constant EXPIRES_AT = 1_798_743_600;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH02 public immutable drop;
    /// @dev `leaves[p]` is the leaf of index `leafIndexes[p]` for the account `leafClaimants[p]`.
    bytes32[] internal leaves;
    uint256[] internal leafIndexes;
    address[] internal leafClaimants;

    /// @dev The clock is kept here and re-applied in every action, so it never depends on the runner.
    uint256 public currentTime = UNLOCK_AT - 6 hours;

    struct Model {
        bool claimed;
        address claimant;
        bytes32 leaf;
        uint256 claimedAt;
    }

    mapping(uint256 index => Model) internal model;
    uint256[] public touched;

    uint256 public totalDeposited;
    uint256 public totalSwept;
    uint256 public successfulClaims;
    uint256 public successfulSweeps;
    uint256 public claimsRefusedOutsideWindow;
    uint256 public takeoversRefused;

    constructor(
        TimeLockMerkleDropH02 drop_,
        bytes32[] memory leaves_,
        uint256[] memory leafIndexes_,
        address[] memory leafClaimants_
    ) {
        drop = drop_;
        leaves = leaves_;
        leafIndexes = leafIndexes_;
        leafClaimants = leafClaimants_;
    }

    function touchedCount() external view returns (uint256) {
        return touched.length;
    }

    function modelOf(uint256 index) external view returns (Model memory) {
        return model[index];
    }

    modifier atCurrentTime() {
        vm.warp(currentTime);
        _;
    }

    function advanceTime(uint256 delta) external {
        currentTime += bound(delta, 0, 90 minutes);
        vm.warp(currentTime);
    }

    function jumpToBoundary(uint256 which) external {
        uint256[4] memory boundaries = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        uint256 target = boundaries[which % 4];
        if (target > currentTime) currentTime = target;
        vm.warp(currentTime);
    }

    /// @dev `mode` picks who sends what. 0..2: the honest claim, the leaf's own index from the leaf's
    /// own claimant. 3: the same calldata resent by another account. 4: the leaf's claimant using the
    /// leaf for another index of the tree. 5: another account presenting the public root with an empty
    /// proof for an index of the tree. Only the honest claim may ever be recorded.
    function claim(uint256 position, uint256 mode, uint256 otherIndex, uint160 callerSeed, bool breakProof)
        external
        atCurrentTime
    {
        position = bound(position, 0, leaves.length - 1);
        mode = bound(mode, 0, 5);
        uint256 index = leafIndexes[position];
        address claimant = leafClaimants[position];
        bytes32 leaf = leaves[position];
        bytes32[] memory proof = MerkleTreeLib.proof(leaves, position);
        address stranger = address(uint160(bound(callerSeed, 0x1000, 0x1010)));

        bool honest = mode < 3;
        if (mode == 3) {
            claimant = stranger;
        } else if (mode == 4) {
            // The tree's indexes are 0..length-1: another one of them, never the leaf's own.
            index = (index + 1 + otherIndex % (leaves.length - 1)) % leaves.length;
        } else if (mode == 5) {
            claimant = stranger;
            index = otherIndex % leaves.length;
            leaf = drop.MERKLE_ROOT();
            proof = new bytes32[](0);
        }
        if (breakProof) leaf = keccak256(abi.encode(leaf));

        bytes4 expected;
        if (currentTime < UNLOCK_AT) expected = TimeLockMerkleDropH02.NotYetUnlocked.selector;
        else if (currentTime >= EXPIRES_AT) expected = TimeLockMerkleDropH02.DropExpired.selector;
        else if (model[index].claimed) expected = TimeLockMerkleDropH02.AlreadyClaimed.selector;
        else if (breakProof || !honest) expected = TimeLockMerkleDropH02.InvalidProof.selector;

        vm.prank(claimant);
        try drop.claim(index, leaf, proof) {
            assertEq(expected, bytes4(0), "claim succeeded where the brief says it reverts");
            model[index] = Model({claimed: true, claimant: claimant, leaf: leaf, claimedAt: currentTime});
            touched.push(index);
            ++successfulClaims;
        } catch (bytes memory reason) {
            assertEq(bytes4(reason), expected, "claim reverted with the wrong error");
            if (
                expected == TimeLockMerkleDropH02.NotYetUnlocked.selector
                    || expected == TimeLockMerkleDropH02.DropExpired.selector
            ) ++claimsRefusedOutsideWindow;
            if (!honest && expected == TimeLockMerkleDropH02.InvalidProof.selector) ++takeoversRefused;
            if (!model[index].claimed) touched.push(index);
        }
    }

    function deposit(uint256 amount) external atCurrentTime {
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(drop).call{value: amount}("");
        assertTrue(ok, "deposit refused");
        totalDeposited += amount;
    }

    function sweep(bool asOwner, uint160 callerSeed, uint160 toSeed) external atCurrentTime {
        address caller = asOwner ? OWNER : address(uint160(bound(callerSeed, 0x2000, 0x2010)));
        address payable to = payable(address(uint160(bound(toSeed, 0x3000, 0x3010))));
        uint256 balance = address(drop).balance;
        uint256 toBefore = to.balance;

        bytes4 expected;
        if (!asOwner) expected = TimeLockMerkleDropH02.NotOwner.selector;
        else if (currentTime < EXPIRES_AT) expected = TimeLockMerkleDropH02.NotExpired.selector;
        else if (balance == 0) expected = TimeLockMerkleDropH02.NothingToSweep.selector;

        vm.prank(caller);
        try drop.sweepAfterExpiry(to) {
            assertEq(expected, bytes4(0), "sweep succeeded where the brief says it reverts");
            assertGe(currentTime, EXPIRES_AT, "sweep before expiry");
            assertEq(address(drop).balance, 0, "sweep left a balance");
            assertEq(to.balance, toBefore + balance, "recipient not paid in full");
            totalSwept += balance;
            ++successfulSweeps;
        } catch (bytes memory reason) {
            assertEq(bytes4(reason), expected, "sweep reverted with the wrong error");
            assertEq(address(drop).balance, balance, "failed sweep moved ETH");
        }
    }
}

contract TimeLockMerkleDropH02InvariantTest is DropFixture {
    TimeLockMerkleDropH02 internal drop;
    DropHandler internal handler;

    function setUp() public {
        _buildTree();
        drop = _deployWithRoot(treeRoot);
        handler = new DropHandler(drop, leaves, leafIndexes, leafClaimants);
        targetContract(address(handler));
    }

    /// @dev Whatever was tried, an index is only ever recorded for the account its leaf was built for,
    /// with that leaf: no index of the tree is held by anyone else.
    function invariant_everyRecordBelongsToItsOwnClaimant() public view {
        for (uint256 index; index < LEAF_COUNT; ++index) {
            (address claimant, bytes32 leaf,) = drop.claimRecord(index);
            if (drop.isClaimed(index)) {
                assertEq(claimant, leafClaimants[index], "index recorded for another account");
                assertEq(leaf, leaves[index], "index recorded with another leaf");
                assertTrue(drop.isBoundLeaf(leaf, index, claimant), "recorded leaf is not bound");
            } else {
                assertEq(claimant, address(0), "claimant without a claim");
            }
        }
    }

    /// @dev Every index the handler touched reads back exactly as the model says: claimed once, by the
    /// first successful claimant, with its leaf and time, inside the window, and never changed after.
    function invariant_recordsMatchTheModel() public view {
        uint256 count = handler.touchedCount();
        for (uint256 i; i < count; ++i) {
            uint256 index = handler.touched(i);
            DropHandler.Model memory expected = handler.modelOf(index);
            assertEq(drop.isClaimed(index), expected.claimed, "isClaimed");
            _assertRecord(drop, index, expected.claimant, expected.leaf, expected.claimedAt);
            if (expected.claimed) {
                assertGe(expected.claimedAt, UNLOCK_AT, "claimed before unlock");
                assertLt(expected.claimedAt, EXPIRES_AT, "claimed at or after expiry");
            }
        }
    }

    /// @dev ETH only leaves through a sweep: the balance is what came in minus what the owner swept.
    function invariant_ethIsConserved() public view {
        assertEq(address(drop).balance, handler.totalDeposited() - handler.totalSwept());
    }

    /// @dev No sweep can have happened while the clock is still short of expiry.
    function invariant_noSweepBeforeExpiry() public view {
        if (handler.currentTime() < EXPIRES_AT) {
            assertEq(handler.successfulSweeps(), 0);
            assertEq(handler.totalSwept(), 0);
        }
    }

    function invariant_constantsNeverChange() public view {
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.symbol(), "TLMD02");
        assertEq(drop.owner(), OWNER);
        assertEq(drop.MERKLE_ROOT(), treeRoot);
        assertEq(drop.isWindowOpen(), block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT);
    }
}
