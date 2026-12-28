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
    bytes32[] internal leaves;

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

    constructor(TimeLockMerkleDropH02 drop_, bytes32[] memory leaves_) {
        drop = drop_;
        leaves = leaves_;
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

    function claim(uint256 index, uint256 position, uint160 claimantSeed, bool breakProof) external atCurrentTime {
        // A small index space, so duplicates are common.
        index = bound(index, 0, 600);
        position = bound(position, 0, leaves.length - 1);
        address claimant = address(uint160(bound(claimantSeed, 0x1000, 0x1010)));
        bytes32 leaf = leaves[position];
        bytes32[] memory proof = MerkleTreeLib.proof(leaves, position);
        if (breakProof) leaf = keccak256(abi.encode(leaf));

        bytes4 expected;
        if (currentTime < UNLOCK_AT) expected = TimeLockMerkleDropH02.NotYetUnlocked.selector;
        else if (currentTime >= EXPIRES_AT) expected = TimeLockMerkleDropH02.DropExpired.selector;
        else if (model[index].claimed) expected = TimeLockMerkleDropH02.AlreadyClaimed.selector;
        else if (breakProof) expected = TimeLockMerkleDropH02.InvalidProof.selector;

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
        handler = new DropHandler(drop, leaves);
        targetContract(address(handler));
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
