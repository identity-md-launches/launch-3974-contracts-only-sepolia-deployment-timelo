// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {MerkleTreeLib} from "./utils/MerkleTreeLib.sol";
import {Boomerang, CallbackRecipient, Create2Factory, ForceFeeder} from "./utils/Recipients.sol";

/// @notice Inputs and callers the drop did not choose: raw calldata, forced ETH, hostile sweep recipients,
/// unusual trees, and the exact ABI, logs and storage that indexers and other contracts depend on.
contract TimeLockMerkleDropH02AdversarialTest is DropFixture {
    TimeLockMerkleDropH02 internal drop;

    uint256 internal constant BITMAP_SLOT = 1;
    uint256 internal constant RECORDS_SLOT = 2;

    function setUp() public {
        drop = _deployProduction();
    }

    function _none() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    /// @dev The production runtime on a tree of one leaf, alice's leaf of `index`. That leaf is the root,
    /// so its valid proof is the empty one and any other failure in a test is the failure it is about.
    function _dropForAlice(uint256 index) internal returns (TimeLockMerkleDropH02 single, bytes32 leaf) {
        leaf = _boundLeaf(0, index, alice);
        single = _deployWithRoot(leaf);
    }

    // ───────────────────────────────────────────── deployment ─────────────────────────────────────────────

    /// @dev As the launch does it: a factory runs the bare creation code with CREATE2. The factory gets no
    /// power, and the runtime does not depend on who deployed it or when.
    function testFuzz_deploy_throughAFactoryAtAnyTime(uint256 timestamp, bytes32 salt) public {
        vm.warp(timestamp);
        Create2Factory factory = new Create2Factory();
        address created = factory.deploy(type(TimeLockMerkleDropH02).creationCode, salt);
        assertTrue(created != address(0), "constructor reverted");
        assertEq(created.codehash, address(drop).codehash, "runtime depends on the deployment");

        TimeLockMerkleDropH02 launched = TimeLockMerkleDropH02(payable(created));
        assertEq(launched.owner(), OWNER);
        vm.deal(created, 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH02.NotOwner.selector);
        vm.prank(address(factory));
        launched.sweepAfterExpiry(payable(address(factory)));
    }

    function test_deploy_refusesEth() public {
        Create2Factory factory = new Create2Factory();
        address created = factory.deploy{value: 1 wei}(type(TimeLockMerkleDropH02).creationCode, 0);
        assertEq(created, address(0), "the constructor must not be payable");
    }

    // ───────────────────────────────────────────── exact ABI ─────────────────────────────────────────────

    /// @dev Signatures are spelled out here, so a changed type or name fails even though the other tests
    /// would follow it through the compiler.
    function test_abi_signaturesMatchTheBrief() public pure {
        assertEq(TimeLockMerkleDropH02.claim.selector, bytes4(keccak256("claim(uint256,bytes32,bytes32[])")));
        assertEq(TimeLockMerkleDropH02.verifyLeaf.selector, bytes4(keccak256("verifyLeaf(bytes32,bytes32[])")));
        assertEq(TimeLockMerkleDropH02.isBoundLeaf.selector, bytes4(keccak256("isBoundLeaf(bytes32,uint256,address)")));
        assertEq(TimeLockMerkleDropH02.sweepAfterExpiry.selector, bytes4(keccak256("sweepAfterExpiry(address)")));
        assertEq(TimeLockMerkleDropH02.claimRecord.selector, bytes4(keccak256("claimRecord(uint256)")));
        assertEq(TimeLockMerkleDropH02.isClaimed.selector, bytes4(keccak256("isClaimed(uint256)")));
        assertEq(TimeLockMerkleDropH02.isWindowOpen.selector, bytes4(keccak256("isWindowOpen()")));
        assertEq(TimeLockMerkleDropH02.symbol.selector, bytes4(keccak256("symbol()")));
        assertEq(TimeLockMerkleDropH02.totalSupply.selector, bytes4(keccak256("totalSupply()")));
        assertEq(TimeLockMerkleDropH02.NotYetUnlocked.selector, bytes4(keccak256("NotYetUnlocked()")));
        assertEq(TimeLockMerkleDropH02.DropExpired.selector, bytes4(keccak256("DropExpired()")));
        assertEq(TimeLockMerkleDropH02.AlreadyClaimed.selector, bytes4(keccak256("AlreadyClaimed()")));
        assertEq(TimeLockMerkleDropH02.InvalidProof.selector, bytes4(keccak256("InvalidProof()")));
    }

    function test_claim_emitsExactlyOneLogWithTheBriefsLayout() public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(type(uint256).max);
        vm.warp(UNLOCK_AT + 123);
        vm.recordLogs();
        vm.prank(alice);
        single.claim(type(uint256).max, leaf, _none());
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(single));
        assertEq(logs[0].topics.length, 4);
        assertEq(logs[0].topics[0], keccak256("DropClaimed(uint8,uint256,address,bytes32,uint64)"));
        assertEq(logs[0].topics[1], bytes32(uint256(2)));
        assertEq(logs[0].topics[2], bytes32(type(uint256).max));
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(alice))));
        assertEq(logs[0].data, abi.encode(leaf, UNLOCK_AT + 123));
    }

    /// @dev The return order of `claimRecord` is (claimant, leaf, claimedAt), read here as raw words.
    function test_claimRecord_rawReturnLayout() public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(4);
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        single.claim(4, leaf, _none());
        (bool ok, bytes memory out) = address(single).staticcall(abi.encodeWithSignature("claimRecord(uint256)", 4));
        assertTrue(ok);
        assertEq(out, abi.encode(alice, leaf, UNLOCK_AT));
    }

    // ───────────────────────────────────────────── raw calldata ─────────────────────────────────────────────

    function _isKnown(bytes4 selector) internal pure returns (bool) {
        return selector == TimeLockMerkleDropH02.claim.selector || selector == TimeLockMerkleDropH02.verifyLeaf.selector
            || selector == TimeLockMerkleDropH02.sweepAfterExpiry.selector
            || selector == TimeLockMerkleDropH02.claimRecord.selector
            || selector == TimeLockMerkleDropH02.isBoundLeaf.selector
            || selector == TimeLockMerkleDropH02.isClaimed.selector
            || selector == TimeLockMerkleDropH02.isWindowOpen.selector
            || selector == TimeLockMerkleDropH02.symbol.selector
            || selector == TimeLockMerkleDropH02.totalSupply.selector
            || selector == TimeLockMerkleDropH02.owner.selector || selector == bytes4(keccak256("OWNER()"))
            || selector == bytes4(keccak256("DROP_HOUR()")) || selector == bytes4(keccak256("UNLOCK_AT()"))
            || selector == bytes4(keccak256("EXPIRES_AT()")) || selector == bytes4(keccak256("MERKLE_ROOT()"));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_unknownCalldata_reverts(bytes4 selector, bytes calldata args, uint96 value, bool asOwner) public {
        vm.assume(!_isKnown(selector));
        address caller = asOwner ? OWNER : alice;
        vm.deal(caller, value);
        vm.warp(EXPIRES_AT);
        vm.prank(caller);
        (bool ok,) = address(drop).call{value: value}(bytes.concat(selector, args));
        assertFalse(ok, "an unknown call was accepted");
        assertEq(address(drop).balance, 0);
    }

    /// @dev The names an admin, token or proxy surface would use, tried by the owner inside the window.
    function test_noAdminTokenOrProxySurface() public {
        bytes[14] memory calls = [
            abi.encodeWithSignature("pause()"),
            abi.encodeWithSignature("unpause()"),
            abi.encodeWithSignature("paused()"),
            abi.encodeWithSignature("initialize()"),
            abi.encodeWithSignature("setMerkleRoot(bytes32)", bytes32(0)),
            abi.encodeWithSignature("setOwner(address)", alice),
            abi.encodeWithSignature("upgradeToAndCall(address,bytes)", alice, ""),
            abi.encodeWithSignature("withdraw()"),
            abi.encodeWithSignature("sweep(address)", alice),
            abi.encodeWithSignature("transfer(address,uint256)", alice, 0),
            abi.encodeWithSignature("transferFrom(address,address,uint256)", alice, bob, 0),
            abi.encodeWithSignature("approve(address,uint256)", alice, 0),
            abi.encodeWithSignature("balanceOf(address)", alice),
            abi.encodeWithSignature("decimals()")
        ];
        vm.warp(UNLOCK_AT);
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(OWNER);
            (bool ok,) = address(drop).call(calls[i]);
            assertFalse(ok, "unexpected function");
        }
    }

    /// @dev One to three bytes of calldata reach neither a function nor `receive`.
    function test_shortCalldata_reverts() public {
        vm.deal(address(this), 1 ether);
        bytes memory data;
        for (uint256 i; i < 3; ++i) {
            data = bytes.concat(data, hex"4e");
            (bool ok,) = address(drop).call{value: 1 wei}(data);
            assertFalse(ok);
        }
        assertEq(address(drop).balance, 0);
    }

    function test_claim_malformedProofCalldataReverts() public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(0);
        vm.warp(UNLOCK_AT);
        bytes4 selector = TimeLockMerkleDropH02.claim.selector;
        bytes[5] memory calls = [
            abi.encodePacked(selector),
            // No proof argument at all.
            abi.encodePacked(selector, uint256(0), leaf),
            // The proof's offset points past the calldata.
            abi.encodePacked(selector, uint256(0), leaf, uint256(0x1000)),
            // The proof claims one element more than is supplied.
            abi.encodePacked(selector, uint256(0), leaf, uint256(0x60), uint256(1)),
            // The proof claims 2**256 - 1 elements.
            abi.encodePacked(selector, uint256(0), leaf, uint256(0x60), type(uint256).max)
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(alice);
            (bool ok,) = address(single).call(calls[i]);
            assertFalse(ok, "malformed claim accepted");
        }
        _assertUnclaimed(single, 0);

        // The same encoding, well formed, is accepted: the calls above failed for their defect only.
        vm.prank(alice);
        (bool good,) = address(single).call(abi.encodePacked(selector, uint256(0), leaf, uint256(0x60), uint256(0)));
        assertTrue(good);
        assertTrue(single.isClaimed(0));
    }

    function test_sweep_rejectsAnAddressWithDirtyUpperBits() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool ok,) = address(drop)
            .call(
                abi.encodePacked(
                    TimeLockMerkleDropH02.sweepAfterExpiry.selector, uint256(uint160(alice)) | (uint256(1) << 200)
                )
            );
        assertFalse(ok);
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweep_isNotPayable() public {
        vm.deal(address(drop), 1 ether);
        vm.deal(OWNER, 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool ok,) =
            address(drop).call{value: 1 wei}(abi.encodeCall(TimeLockMerkleDropH02.sweepAfterExpiry, (payable(alice))));
        assertFalse(ok);
        assertEq(address(drop).balance, 1 ether);
    }

    // ───────────────────────────────────────────── time ─────────────────────────────────────────────

    /// @dev `claimedAt` is a uint64, the window is not: a time that only looks open after truncation is shut.
    function test_window_doesNotReopenWhenTheTimeWrapsUint64() public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(0);
        uint256 aliased = UNLOCK_AT + (uint256(1) << 64);
        vm.warp(aliased);
        assertEq(uint64(block.timestamp), UNLOCK_AT);
        assertFalse(single.isWindowOpen());
        vm.expectRevert(TimeLockMerkleDropH02.DropExpired.selector);
        vm.prank(alice);
        single.claim(0, leaf, _none());
    }

    /// @dev Around both edges of the window a claim works exactly while it is open, a sweep only after it.
    function testFuzz_claimAndSweepAreNeverBothOpen(uint256 timestamp, bool nearUnlock) public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(0);
        uint256 edge = nearUnlock ? UNLOCK_AT : EXPIRES_AT;
        timestamp = bound(timestamp, edge - 3, edge + 3);
        vm.deal(address(single), 1 ether);
        vm.warp(timestamp);
        bool open = single.isWindowOpen();

        vm.prank(alice);
        (bool claimed,) = address(single).call(abi.encodeCall(TimeLockMerkleDropH02.claim, (0, leaf, _none())));
        vm.prank(OWNER);
        (bool swept,) = address(single).call(abi.encodeCall(TimeLockMerkleDropH02.sweepAfterExpiry, (payable(alice))));

        assertEq(claimed, open, "claim disagrees with isWindowOpen");
        assertFalse(claimed && swept, "both open");
        assertEq(swept, timestamp >= EXPIRES_AT, "sweep gate");
    }

    // ───────────────────────────────────────── storage footprint ─────────────────────────────────────────

    /// @dev A claim writes its bitmap word and its own two-slot record, once each, and nothing else.
    function testFuzz_claim_writesOnlyItsOwnSlots(uint256 index) public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(index);
        vm.warp(UNLOCK_AT);
        vm.record();
        vm.prank(alice);
        single.claim(index, leaf, _none());
        (, bytes32[] memory writes) = vm.accesses(address(single));

        bytes32 word = keccak256(abi.encode(index >> 8, BITMAP_SLOT));
        uint256 recordSlot = uint256(keccak256(abi.encode(index, RECORDS_SLOT)));
        assertEq(writes.length, 3);
        for (uint256 i; i < writes.length; ++i) {
            uint256 slot = uint256(writes[i]);
            assertTrue(writes[i] == word || slot == recordSlot || slot == recordSlot + 1, "foreign slot written");
        }
        assertEq(uint256(vm.load(address(single), word)), uint256(1) << (index % 256));
    }

    /// @dev The owner's only function touches the reentrancy status and no claim, and leaves it released.
    function test_sweep_writesOnlyTheReentrancyStatus() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        bytes32 before = vm.load(address(drop), 0);
        vm.record();
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        (, bytes32[] memory writes) = vm.accesses(address(drop));
        assertGt(writes.length, 0, "no reentrancy status written");
        for (uint256 i; i < writes.length; ++i) {
            assertEq(writes[i], bytes32(0), "sweep wrote claim storage");
        }
        assertEq(vm.load(address(drop), 0), before, "guard left engaged");
    }

    // ───────────────────────────────────────── ETH the drop did not ask for ─────────────────────────────────────────

    /// @dev ETH can arrive without `receive` running. It obeys the same lock and is swept with the rest.
    function test_forcedEth_isLockedThenSwept() public {
        vm.deal(address(this), 3 ether);
        new ForceFeeder{value: 2 ether}(payable(address(drop)));
        (bool ok,) = address(drop).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(drop).balance, 3 ether);

        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));

        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(alice.balance, 3 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_sweep_toTheOwnerItself() public {
        vm.deal(address(drop), 1 wei);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(OWNER));
        assertEq(OWNER.balance, 1 wei);
    }

    // ───────────────────────────────────────── hostile sweep recipients ─────────────────────────────────────────

    /// @dev A recipient that is not the owner calls back mid-payment: the second sweep meets the guard, the
    /// claim meets the closed window, the balance it sees is already gone, and it is paid once.
    function test_sweep_recipientCallingBackGetsNothingMore() public {
        CallbackRecipient recipient = new CallbackRecipient();
        vm.deal(address(drop), 2 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(recipient)));

        assertEq(recipient.payments(), 1);
        assertEq(recipient.balanceSeen(), 0);
        assertFalse(recipient.sweepSucceeded());
        assertEq(recipient.sweepError(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertFalse(recipient.claimSucceeded());
        assertEq(recipient.claimError(), TimeLockMerkleDropH02.DropExpired.selector);
        assertEq(address(recipient).balance, 2 ether);
        _assertUnclaimed(drop, 77);
    }

    /// @dev ETH returned from inside the payment stays in the drop and can be swept again.
    function test_sweep_ethReturnedMidSweepIsNotLost() public {
        Boomerang boomerang = new Boomerang();
        vm.deal(address(drop), 2 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(boomerang)));
        assertEq(address(boomerang).balance, 1 ether);
        assertEq(address(drop).balance, 1 ether);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(alice.balance, 1 ether);
        assertEq(address(drop).balance, 0);
    }

    // ───────────────────────────────────────── a failed claim costs nothing ─────────────────────────────────────────

    /// @dev Refused before unlock, for a bad proof and for someone else's leaf, an index is still claimable
    /// by its own claimant.
    function test_claim_failedAttemptsDoNotConsumeTheIndex() public {
        (TimeLockMerkleDropH02 single, bytes32 leaf) = _dropForAlice(5);
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH02.NotYetUnlocked.selector);
        vm.prank(alice);
        single.claim(5, leaf, _none());

        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(alice);
        single.claim(5, bytes32(0), _none());
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(bob);
        single.claim(5, leaf, _none());

        vm.prank(alice);
        single.claim(5, leaf, _none());
        _assertRecord(single, 5, alice, leaf, UNLOCK_AT);
    }

    // ───────────────────────────────────────── trees of every shape ─────────────────────────────────────────

    /// @dev Any leaf of a tree of 1 to 40 leaves, one account per leaf, claims for its account. The same
    /// proof with a correctly formed leaf from outside the tree does not.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_claim_anyTreeSize(uint256 size, uint256 position, uint256 encoding, bytes32 seed) public {
        size = bound(size, 1, 40);
        position = bound(position, 0, size - 1);
        encoding = bound(encoding, 0, ENCODINGS - 1);
        bytes32[] memory tree = new bytes32[](size);
        for (uint256 i; i < size; ++i) {
            tree[i] = _boundLeaf(encoding, i, _account(seed, i));
        }
        bytes32[] memory proof = MerkleTreeLib.proof(tree, position);
        TimeLockMerkleDropH02 sized = _deployWithRoot(MerkleTreeLib.root(tree));
        vm.warp(UNLOCK_AT);

        address outsider = _account(seed, size);
        bytes32 outside = _boundLeaf(encoding, position, outsider);
        assertFalse(sized.verifyLeaf(outside, proof));
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(outsider);
        sized.claim(position, outside, proof);

        address claimant = _account(seed, position);
        assertTrue(sized.verifyLeaf(tree[position], proof));
        vm.prank(claimant);
        sized.claim(position, tree[position], proof);
        _assertRecord(sized, position, claimant, tree[position], UNLOCK_AT);
    }

    function _account(bytes32 seed, uint256 i) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode(seed, i)))));
    }

    /// @dev Proofs far deeper than any real tree still verify, and fail with their last step removed.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_claim_deepProofs(uint256 depth, bytes32 seed) public {
        depth = bound(depth, 1, 256);
        bytes32 leaf = _boundLeaf(0, 0, alice);
        bytes32 node = leaf;
        bytes32[] memory proof = new bytes32[](depth);
        for (uint256 i; i < depth; ++i) {
            proof[i] = keccak256(abi.encode(seed, i));
            node = MerkleTreeLib.hashPair(node, proof[i]);
        }
        TimeLockMerkleDropH02 deep = _deployWithRoot(node);
        vm.warp(EXPIRES_AT - 1);

        bytes32[] memory shorter = new bytes32[](depth - 1);
        for (uint256 i; i < shorter.length; ++i) {
            shorter[i] = proof[i];
        }
        vm.expectRevert(TimeLockMerkleDropH02.InvalidProof.selector);
        vm.prank(alice);
        deep.claim(0, leaf, shorter);

        vm.prank(alice);
        deep.claim(0, leaf, proof);
        assertTrue(deep.isClaimed(0));
    }
}
