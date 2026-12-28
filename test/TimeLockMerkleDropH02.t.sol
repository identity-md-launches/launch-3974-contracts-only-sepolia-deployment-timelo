// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";

/// @dev Refuses every ETH transfer.
contract RejectingRecipient {
    receive() external payable {
        revert("no thanks");
    }
}

/// @dev Placed at the owner's address to try to sweep again from inside the sweep's own ETH transfer.
contract ReentrantSweeper {
    TimeLockMerkleDropH02 public drop;
    bool public reentered;
    bytes4 public reentrySelector;
    uint256 public received;

    function sweep(TimeLockMerkleDropH02 drop_) external {
        drop = drop_;
        drop_.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {
        received += msg.value;
        try drop.sweepAfterExpiry(payable(address(this))) {
            reentered = true;
        } catch (bytes memory reason) {
            reentrySelector = bytes4(reason);
        }
    }
}

/// @notice Tests against the contract exactly as deployed: production root, no patching.
contract TimeLockMerkleDropH02Test is DropFixture {
    TimeLockMerkleDropH02 internal drop;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        drop = _deployProduction();
    }

    // ───────────────────────────────────── deployment & constants ─────────────────────────────────────

    function test_constants_matchTheBrief() public view {
        assertEq(drop.DROP_HOUR(), 2);
        assertEq(drop.UNLOCK_AT(), 1_798_657_200);
        assertEq(drop.EXPIRES_AT(), 1_798_743_600);
        assertEq(drop.MERKLE_ROOT(), 0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923);
        assertEq(drop.OWNER(), 0x293a101C65A367263141E0F354f1c6fCD190CEf3);
    }

    function test_window_isExactly24Hours() public view {
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 86_400);
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 24 hours);
    }

    function test_symbol_isTLMD02() public view {
        assertEq(drop.symbol(), "TLMD02");
    }

    function test_totalSupply_isZero() public view {
        assertEq(drop.totalSupply(), 0);
    }

    function test_totalSupply_staysZeroAfterAClaim() public {
        vm.warp(UNLOCK_AT);
        drop.claim(1, PRODUCTION_ROOT, new bytes32[](0));
        assertEq(drop.totalSupply(), 0);
    }

    function test_owner_isTheLaunchOwnerNotTheDeployer() public view {
        assertEq(drop.owner(), OWNER);
        assertTrue(drop.owner() != address(this), "deployer must not own the drop");
        assertTrue(drop.owner() != tx.origin, "tx.origin must not own the drop");
        assertTrue(drop.owner() != address(0));
    }

    function test_constructor_takesNoArguments() public pure {
        // The creation code is the whole init code: nothing is appended to it at deployment.
        assertGt(type(TimeLockMerkleDropH02).creationCode.length, 0);
    }

    function testFuzz_constructor_neverRevertsOnTimestamp(uint256 timestamp) public {
        vm.warp(timestamp);
        TimeLockMerkleDropH02 fresh = new TimeLockMerkleDropH02();
        assertGt(address(fresh).code.length, 0);
        assertEq(fresh.UNLOCK_AT(), UNLOCK_AT);
    }

    function test_constructor_deploysBeforeDuringAndAfterTheWindow() public {
        uint256[5] memory times = [uint256(0), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT, type(uint256).max];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            assertGt(address(new TimeLockMerkleDropH02()).code.length, 0);
        }
    }

    function test_freshState_nothingClaimed() public view {
        _assertUnclaimed(drop, 0);
        _assertUnclaimed(drop, 1);
        _assertUnclaimed(drop, 255);
        _assertUnclaimed(drop, 256);
        _assertUnclaimed(drop, type(uint256).max);
    }

    /// @dev The launch floor's rule: at most 24 576 bytes, and no reachable DELEGATECALL, CALLCODE or
    /// SELFDESTRUCT.
    function test_runtime_isBoundedAndHasNoEscapeOpcodes() public view {
        bytes memory code = address(drop).code;
        assertGt(code.length, 0);
        assertLe(code.length, 24_576);
        bool reachable = true;
        for (uint256 j; j < code.length; ++j) {
            uint8 op = uint8(code[j]);
            if (op == 0x5b) reachable = true;
            if (op >= 0x60 && op <= 0x7f) {
                j += op - 0x5f;
                continue;
            }
            if (reachable) assertTrue(op != 0xf4 && op != 0xf2 && op != 0xff, "forbidden opcode");
            if (op == 0x00 || op == 0x56 || op == 0xf3 || op == 0xfd || op == 0xfe || op == 0xff) reachable = false;
        }
    }

    function test_unknownSelector_reverts() public {
        (bool ok,) = address(drop).call(abi.encodeWithSignature("pause()"));
        assertFalse(ok, "no pause function");
        (ok,) = address(drop).call(abi.encodeWithSignature("transferOwnership(address)", alice));
        assertFalse(ok, "ownership is fixed");
        (ok,) = address(drop).call(abi.encodeWithSignature("renounceOwnership()"));
        assertFalse(ok, "ownership is fixed");
        (ok,) = address(drop).call(abi.encodeWithSignature("upgradeTo(address)", alice));
        assertFalse(ok, "not upgradeable");
        (ok,) = address(drop).call(abi.encodeWithSignature("mint(address,uint256)", alice, 1));
        assertFalse(ok, "no minting");
    }

    // ─────────────────────────────────────────── isWindowOpen ───────────────────────────────────────────

    function test_isWindowOpen_boundaries() public {
        vm.warp(UNLOCK_AT - 1);
        assertFalse(drop.isWindowOpen(), "one second early");
        vm.warp(UNLOCK_AT);
        assertTrue(drop.isWindowOpen(), "at unlock");
        vm.warp(EXPIRES_AT - 1);
        assertTrue(drop.isWindowOpen(), "last second");
        vm.warp(EXPIRES_AT);
        assertFalse(drop.isWindowOpen(), "at expiry");
        vm.warp(EXPIRES_AT + 1);
        assertFalse(drop.isWindowOpen(), "after expiry");
    }

    function testFuzz_isWindowOpen_matchesDefinition(uint256 timestamp) public {
        vm.warp(timestamp);
        assertEq(drop.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    function testFuzz_isWindowOpen_trueInsideTheWindow(uint256 timestamp) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);
        assertTrue(drop.isWindowOpen());
    }

    // ───────────────────────────────── claim against the production root ─────────────────────────────────

    /// @dev OpenZeppelin's verification folds the proof over the leaf and compares with the root, so the
    /// root with an empty proof always verifies. It is the one proof against the production root that
    /// can be written without the tree, and it is used below to exercise the unmodified contract.
    function test_verifyLeaf_rootWithEmptyProofVerifies() public view {
        assertTrue(drop.verifyLeaf(PRODUCTION_ROOT, new bytes32[](0)));
    }

    function test_verifyLeaf_rejectsWrongLeaves() public view {
        bytes32[] memory empty = new bytes32[](0);
        assertFalse(drop.verifyLeaf(bytes32(0), empty));
        assertFalse(drop.verifyLeaf(bytes32(uint256(PRODUCTION_ROOT) ^ 1), empty));
        bytes32[] memory one = new bytes32[](1);
        one[0] = PRODUCTION_ROOT;
        assertFalse(drop.verifyLeaf(PRODUCTION_ROOT, one));
    }

    function testFuzz_verifyLeaf_matchesOpenZeppelin(bytes32 leaf, bytes32[] calldata proof) public view {
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.verify(proof, PRODUCTION_ROOT, leaf));
    }

    function test_claim_production_revertsOneSecondBeforeUnlock() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        drop.claim(0, PRODUCTION_ROOT, new bytes32[](0));
        _assertUnclaimed(drop, 0);
    }

    function test_claim_production_succeedsExactlyAtUnlock() public {
        vm.warp(UNLOCK_AT);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.DropClaimed(2, 7, alice, PRODUCTION_ROOT, uint64(UNLOCK_AT));
        vm.prank(alice);
        drop.claim(7, PRODUCTION_ROOT, new bytes32[](0));

        assertTrue(drop.isClaimed(7));
        _assertRecord(drop, 7, alice, PRODUCTION_ROOT, UNLOCK_AT);
    }

    function test_claim_production_succeedsOneSecondBeforeExpiry() public {
        vm.warp(EXPIRES_AT - 1);
        vm.prank(bob);
        drop.claim(7, PRODUCTION_ROOT, new bytes32[](0));

        assertTrue(drop.isClaimed(7));
        _assertRecord(drop, 7, bob, PRODUCTION_ROOT, EXPIRES_AT - 1);
    }

    function test_claim_production_revertsExactlyAtExpiry() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        drop.claim(0, PRODUCTION_ROOT, new bytes32[](0));
        _assertUnclaimed(drop, 0);
    }

    function test_claim_production_revertsOnDuplicate() public {
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        drop.claim(7, PRODUCTION_ROOT, new bytes32[](0));

        vm.warp(UNLOCK_AT + 1 hours);
        vm.expectRevert(TimeLockMerkleDropH02.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(7, PRODUCTION_ROOT, new bytes32[](0));

        _assertRecord(drop, 7, alice, PRODUCTION_ROOT, UNLOCK_AT);
    }

    function testFuzz_claim_production_revertsOnInvalidProof(
        uint256 index,
        bytes32 leaf,
        bytes32[] calldata proof,
        uint256 timestamp
    ) public {
        vm.assume(!MerkleProof.verify(proof, PRODUCTION_ROOT, leaf));
        vm.warp(bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1));
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        drop.claim(index, leaf, proof);
        _assertUnclaimed(drop, index);
    }

    function test_claim_isNotPayable() public {
        vm.warp(UNLOCK_AT);
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: 1 wei}(
            abi.encodeCall(TimeLockMerkleDropH02.claim, (0, PRODUCTION_ROOT, new bytes32[](0)))
        );
        assertFalse(ok, "claim must refuse ETH");
        _assertUnclaimed(drop, 0);
    }

    // ───────────────────────────────────────────── receive ─────────────────────────────────────────────

    function test_receive_acceptsEthAndEmits() public {
        vm.deal(alice, 3 ether);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.EthReceived(alice, 2 ether);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: 2 ether}("");
        assertTrue(ok);
        assertEq(address(drop).balance, 2 ether);
    }

    function test_receive_worksWithTheTransferStipend() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        payable(address(drop)).transfer(1 ether);
        assertEq(address(drop).balance, 1 ether);
    }

    function test_claim_paysNothingOut() public {
        vm.deal(address(drop), 5 ether);
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        drop.claim(0, PRODUCTION_ROOT, new bytes32[](0));
        assertEq(address(drop).balance, 5 ether);
        assertEq(alice.balance, 0);
    }

    // ───────────────────────────────────────── sweepAfterExpiry ─────────────────────────────────────────

    function test_sweep_revertsOneSecondBeforeExpiry() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_revertsBeforeAndDuringTheWindow() public {
        vm.deal(address(drop), 1 ether);
        uint256[4] memory times = [uint256(1), UNLOCK_AT - 1, UNLOCK_AT, UNLOCK_AT + 12 hours];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectRevert(TimeLockMerkleDropH02.NotExpired.selector);
            vm.prank(OWNER);
            drop.sweepAfterExpiry(payable(alice));
        }
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_succeedsExactlyAtExpiry() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH02.SweptAfterExpiry(alice, 1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));

        assertEq(address(drop).balance, 0);
        assertEq(alice.balance, 1 ether);
    }

    function test_sweep_revertsForNonOwnerEvenAfterExpiry() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT + 1 days);

        vm.expectRevert(TimeLockMerkleDropH02.NotOwner.selector);
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(alice));

        // The deployer has no power either.
        vm.expectRevert(TimeLockMerkleDropH02.NotOwner.selector);
        drop.sweepAfterExpiry(payable(address(this)));

        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_nonOwnerIsRefusedBeforeTheTimeCheck() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.NotOwner.selector);
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(alice));
    }

    function test_sweep_revertsOnZeroRecipient() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidRecipient.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_revertsWhenRecipientIsTheDropItself() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidRecipient.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(drop)));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_revertsWhenEmpty() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.NothingToSweep.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
    }

    function test_sweep_revertsWhenRecipientRejects() public {
        RejectingRecipient rejecting = new RejectingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.expectRevert(TimeLockMerkleDropH02.SweepFailed.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(rejecting)));
        assertEq(address(drop).balance, 1 ether, "a failed sweep keeps the balance");

        // A rejecting recipient does not lock the funds: the owner picks another one.
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(alice.balance, 1 ether);
    }

    function test_sweep_canRunAgainWhenMoreEthArrives() public {
        vm.warp(EXPIRES_AT);
        vm.deal(address(drop), 1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));

        vm.expectRevert(TimeLockMerkleDropH02.NothingToSweep.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));

        vm.deal(bob, 2 ether);
        vm.prank(bob);
        (bool ok,) = address(drop).call{value: 2 ether}("");
        assertTrue(ok);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(alice.balance, 3 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_sweep_isGuardedAgainstReentrancy() public {
        vm.etch(OWNER, address(new ReentrantSweeper()).code);
        ReentrantSweeper sweeper = ReentrantSweeper(payable(OWNER));
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        sweeper.sweep(drop);

        assertEq(sweeper.received(), 1 ether, "paid once");
        assertFalse(sweeper.reentered(), "the nested sweep must not succeed");
        assertEq(sweeper.reentrySelector(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(address(drop).balance, 0);
        assertEq(OWNER.balance, 1 ether);
    }

    function test_sweep_leavesClaimRecordsUntouched() public {
        vm.warp(UNLOCK_AT + 5);
        vm.prank(alice);
        drop.claim(42, PRODUCTION_ROOT, new bytes32[](0));

        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(bob));

        assertTrue(drop.isClaimed(42));
        _assertRecord(drop, 42, alice, PRODUCTION_ROOT, UNLOCK_AT + 5);
    }

    function testFuzz_sweep_revertsForAnyNonOwner(address caller, uint256 timestamp, address payable to) public {
        vm.assume(caller != OWNER);
        vm.deal(address(drop), 1 ether);
        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.NotOwner.selector);
        vm.prank(caller);
        drop.sweepAfterExpiry(to);
        assertEq(address(drop).balance, 1 ether);
    }

    function testFuzz_sweep_revertsAnyTimeBeforeExpiry(uint256 timestamp, uint96 amount) public {
        timestamp = bound(timestamp, 0, EXPIRES_AT - 1);
        vm.deal(address(drop), amount);
        vm.warp(timestamp);
        vm.expectRevert(TimeLockMerkleDropH02.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(address(drop).balance, amount);
    }

    function testFuzz_sweep_movesTheWholeBalanceAnyTimeFromExpiry(uint256 timestamp, uint96 amount) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint256).max);
        amount = uint96(bound(amount, 1, type(uint96).max));
        vm.deal(address(drop), amount);
        vm.warp(timestamp);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));

        assertEq(address(drop).balance, 0);
        assertEq(alice.balance, amount);
    }
}
