// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {Boomerang, CallbackRecipient, ForceFeeder, Refuser} from "./utils/Recipients.sol";

/// @dev Random claims, deposits, forced ETH and sweeps to hostile recipients, on the unmodified contract.
/// Every call's result is predicted from the brief before the call is made.
contract ProductionHandler is Test {
    uint256 internal constant UNLOCK_AT = 1_798_657_200;
    uint256 internal constant EXPIRES_AT = 1_798_743_600;
    bytes32 internal constant ROOT = 0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH02 public immutable drop;

    /// @dev Both ends of the first words and of the last one, and indexes half a word apart.
    uint256[] public indexes;
    /// @dev Everywhere a sweep may be aimed; the last two are never valid.
    address[] public recipients;

    /// @dev Kept here and re-applied by every action, so it does not depend on the runner.
    uint256 public clock = UNLOCK_AT - 3 hours;

    /// @dev Hash of the record at the moment its claim succeeded; zero while unclaimed.
    mapping(uint256 index => bytes32) public firstRecord;
    uint256 public claims;
    uint256 public ethIn;
    uint256 public sweeps;
    uint256 public refusedSweeps;

    constructor(TimeLockMerkleDropH02 drop_) {
        drop = drop_;
        uint256 max = type(uint256).max;
        indexes = [uint256(0), 1, 254, 255, 256, 257, 511, 512, max - 256, max - 255, max - 1, max, 128, 384, max - 128];
        recipients = [
            makeAddr("plain wallet"),
            OWNER,
            address(new Refuser()),
            address(new Boomerang()),
            address(new CallbackRecipient()),
            address(0),
            address(drop_)
        ];
    }

    function indexCount() external view returns (uint256) {
        return indexes.length;
    }

    /// @dev ETH held by everyone a sweep can pay.
    function ethPaidOut() external view returns (uint256 total) {
        for (uint256 i; i < 5; ++i) {
            total += recipients[i].balance;
        }
    }

    function recordHash(uint256 index) public view returns (bytes32) {
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        return keccak256(abi.encode(claimant, leaf, claimedAt));
    }

    function wait_(uint256 delta) external {
        clock += bound(delta, 0, 3 hours);
        vm.warp(clock);
    }

    function goToEdge(uint256 which) external {
        uint256[4] memory edges = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        uint256 edge = edges[bound(which, 0, 3)];
        if (edge > clock) clock = edge;
        vm.warp(clock);
    }

    function claim(uint256 pick, address claimant, bool validProof) external {
        vm.warp(clock);
        uint256 index = indexes[bound(pick, 0, indexes.length - 1)];
        claimant = address(uint160(bound(uint160(claimant), 1, type(uint160).max)));
        bytes32 leaf = validProof ? ROOT : keccak256(abi.encode(claimant));

        bytes4 expected;
        if (clock < UNLOCK_AT) expected = TimeLockMerkleDropH02.NotYetUnlocked.selector;
        else if (clock >= EXPIRES_AT) expected = TimeLockMerkleDropH02.DropExpired.selector;
        else if (firstRecord[index] != 0) expected = TimeLockMerkleDropH02.AlreadyClaimed.selector;
        else if (!validProof) expected = TimeLockMerkleDropH02.InvalidProof.selector;

        vm.prank(claimant);
        (bool ok, bytes memory reason) =
            address(drop).call(abi.encodeCall(TimeLockMerkleDropH02.claim, (index, leaf, new bytes32[](0))));
        assertEq(ok, expected == bytes4(0), "claim outcome");
        if (!ok) {
            assertEq(reason, abi.encodePacked(expected), "claim error");
            return;
        }
        firstRecord[index] = keccak256(abi.encode(claimant, leaf, clock));
        ++claims;
    }

    function deposit(uint256 amount, bool forced) external {
        vm.warp(clock);
        amount = bound(amount, 0, 100 ether);
        vm.deal(address(this), amount);
        if (forced) {
            new ForceFeeder{value: amount}(payable(address(drop)));
        } else {
            (bool ok,) = address(drop).call{value: amount}("");
            assertTrue(ok, "deposit refused");
        }
        ethIn += amount;
    }

    function sweep(uint256 pick, address stranger, bool asOwner) external {
        vm.warp(clock);
        pick = bound(pick, 0, recipients.length - 1);
        address to = recipients[pick];
        address caller = asOwner || stranger == OWNER ? OWNER : stranger;
        uint256 held = address(drop).balance;
        uint256 toBefore = to.balance;

        bytes4 expected;
        if (caller != OWNER) expected = TimeLockMerkleDropH02.NotOwner.selector;
        else if (clock < EXPIRES_AT) expected = TimeLockMerkleDropH02.NotExpired.selector;
        else if (pick >= 5) expected = TimeLockMerkleDropH02.InvalidRecipient.selector;
        else if (held == 0) expected = TimeLockMerkleDropH02.NothingToSweep.selector;
        else if (pick == 2) expected = TimeLockMerkleDropH02.SweepFailed.selector;

        vm.prank(caller);
        (bool ok, bytes memory reason) =
            address(drop).call(abi.encodeCall(TimeLockMerkleDropH02.sweepAfterExpiry, (payable(to))));
        assertEq(ok, expected == bytes4(0), "sweep outcome");
        if (!ok) {
            assertEq(reason, abi.encodePacked(expected), "sweep error");
            assertEq(address(drop).balance, held, "a refused sweep moved ETH");
            ++refusedSweeps;
            return;
        }
        // Only the recipient that returns half mid-payment leaves anything behind.
        uint256 returned = pick == 3 ? held / 2 : 0;
        assertEq(address(drop).balance, returned, "left in the drop");
        assertEq(to.balance, toBefore + held - returned, "paid to the recipient");
        ++sweeps;
    }
}

/// @notice Invariants over the bytecode exactly as deployed.
/// forge-config: default.invariant.runs = 256
/// forge-config: default.invariant.depth = 100
contract TimeLockMerkleDropH02ProductionInvariantTest is DropFixture {
    TimeLockMerkleDropH02 internal drop;
    ProductionHandler internal handler;

    function setUp() public {
        drop = _deployProduction();
        handler = new ProductionHandler(drop);
        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = ProductionHandler.wait_.selector;
        selectors[1] = ProductionHandler.goToEdge.selector;
        selectors[2] = ProductionHandler.claim.selector;
        selectors[3] = ProductionHandler.deposit.selector;
        selectors[4] = ProductionHandler.sweep.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    /// @dev Every wei ever sent in is in the drop or with someone the owner swept to.
    function _checkEthConserved() internal view {
        assertEq(address(drop).balance + handler.ethPaidOut(), handler.ethIn(), "ETH lost or created");
    }

    /// @dev Until expiry the drop holds everything it was ever sent, whatever anyone called.
    function _checkLockedUntilExpiry() internal view {
        if (handler.clock() < EXPIRES_AT) {
            assertEq(address(drop).balance, handler.ethIn(), "ETH left before expiry");
            assertEq(handler.sweeps(), 0);
        }
    }

    /// @dev The bitmap and the records agree, and a record never changes after its claim.
    function _checkRecords() internal view {
        uint256 count = handler.indexCount();
        for (uint256 i; i < count; ++i) {
            uint256 index = handler.indexes(i);
            bytes32 first = handler.firstRecord(index);
            assertEq(drop.isClaimed(index), first != 0, "bitmap");
            if (first == 0) _assertRecord(drop, index, address(0), 0, 0);
            else assertEq(handler.recordHash(index), first, "record changed");
        }
    }

    /// @dev Exactly one bit is set per successful claim: no claim marks a neighbour.
    function _checkBitCount() internal view {
        uint256 last = type(uint256).max >> 8;
        uint256[5] memory words = [uint256(0), 1, 2, last - 1, last];
        uint256 bits;
        for (uint256 i; i < words.length; ++i) {
            uint256 word = uint256(vm.load(address(drop), keccak256(abi.encode(words[i], uint256(1)))));
            for (; word != 0; word &= word - 1) {
                ++bits;
            }
        }
        assertEq(bits, handler.claims(), "bits set");
    }

    function invariant_ethInEqualsHeldPlusPaidOut() public view {
        _checkEthConserved();
    }

    function invariant_ethIsLockedUntilExpiry() public view {
        _checkLockedUntilExpiry();
    }

    function invariant_claimsAreFinalAndMatchTheBitmap() public view {
        _checkRecords();
    }

    function invariant_oneBitPerClaim() public view {
        _checkBitCount();
    }

    /// @dev OpenZeppelin's guard rests at 1: no path, a failed or reentered sweep included, leaves it taken.
    function invariant_reentrancyGuardIsReleased() public view {
        assertEq(uint256(vm.load(address(drop), 0)), 1);
    }

    /// @dev A fixed walk through the handler, so the campaign above is known to reach claims, refusals and
    /// every kind of sweep, not only calls that revert early.
    function test_handler_reachesEveryPhase() public {
        handler.deposit(10 ether, false);
        handler.deposit(6 ether, true);
        handler.claim(0, address(0xA), true); // too early
        handler.sweep(0, address(0xB), true); // too early
        handler.goToEdge(1);
        handler.claim(0, address(0xA), false); // bad proof
        handler.claim(0, address(0xA), true);
        handler.claim(0, address(0xB), true); // duplicate
        handler.goToEdge(2);
        handler.claim(11, address(0xB), true);
        handler.sweep(0, address(0xB), true); // one second early
        assertEq(handler.claims(), 2);
        assertEq(handler.sweeps(), 0);
        assertEq(handler.refusedSweeps(), 2);

        handler.goToEdge(3);
        handler.claim(1, address(0xA), true); // expired
        handler.sweep(0, address(0xB), false); // stranger
        handler.sweep(2, address(0xB), true); // refuses ETH
        handler.sweep(5, address(0xB), true); // zero address
        handler.sweep(6, address(0xB), true); // the drop itself
        assertEq(handler.refusedSweeps(), 6);
        handler.sweep(3, address(0xB), true); // 16 in, 8 back
        handler.sweep(4, address(0xB), true); // calls back
        handler.sweep(0, address(0xB), true); // nothing left
        assertEq(handler.sweeps(), 2);
        assertEq(handler.refusedSweeps(), 7);
        assertEq(handler.claims(), 2);

        _checkEthConserved();
        _checkRecords();
        _checkBitCount();
        assertEq(handler.ethPaidOut(), 16 ether);
        assertEq(address(drop).balance, 0);
    }
}
