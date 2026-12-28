// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH02} from "../src/TimeLockMerkleDropH02.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {WalletGas} from "./utils/WalletGas.sol";
import {BookkeepingRecipient, Boomerang, CallbackRecipient, GasBurner} from "./utils/Recipients.sol";

/// @notice `sweepAfterExpiry` forwards gas to a recipient and catches its failure, so it must do the same
/// at the lowest gas limit that passes, which is what a wallet sends, as with gas to spare. The other two
/// calls a person sends, `claim` and a plain ETH transfer, are held to the same rule.
contract TimeLockMerkleDropH02WalletGasTest is DropFixture, WalletGas {
    TimeLockMerkleDropH02 internal drop;

    function setUp() public {
        _buildTree();
        drop = _deployWithRoot(treeRoot);
    }

    function _fundAndExpire() internal {
        vm.deal(address(drop), 3 ether);
        vm.warp(EXPIRES_AT);
    }

    function _sweepData(address to) internal pure returns (bytes memory) {
        return abi.encodeCall(TimeLockMerkleDropH02.sweepAfterExpiry, (payable(to)));
    }

    function test_walletGas_sweepToANewWallet() public {
        _fundAndExpire();
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(alice));
    }

    /// @dev The recipient needs over 100 000 gas. If running short inside it were swallowed, the lowest
    /// passing limit would drop the recipient's event.
    function test_walletGas_sweepToARecipientThatWorks() public {
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        _fundAndExpire();
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(recipient)));
    }

    function test_walletGas_sweepToARecipientThatSendsSomeBack() public {
        Boomerang recipient = new Boomerang();
        _fundAndExpire();
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(recipient)));
    }

    function test_walletGas_claimWithAProof() public {
        vm.warp(UNLOCK_AT);
        assertSameAtWalletGas(
            alice, address(drop), abi.encodeCall(TimeLockMerkleDropH02.claim, (0, leaves[0], _proofFor(0)))
        );
    }

    /// @dev The second claim in a bitmap word costs less than the first; it must still do all its work.
    function test_walletGas_claimInAWordAlreadyInUse() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proofFor(0);
        vm.prank(alice);
        drop.claim(0, leaves[0], proof);
        assertSameAtWalletGas(
            bob, address(drop), abi.encodeCall(TimeLockMerkleDropH02.claim, (6, leaves[6], _proofFor(6)))
        );
    }

    function test_walletGas_plainEthTransfer() public {
        vm.deal(alice, 1 ether);
        assertSameAtWalletGas(alice, address(drop), 1 ether, "");
    }

    /// @dev Whatever gas the owner sends, a sweep either pays everything and the recipient finishes its
    /// work, or it reverts and nothing has moved.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_sweep_isAllOrNothingAtAnyGas(uint256 gasLimit) public {
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        _fundAndExpire();
        gasLimit = bound(gasLimit, 0, 300_000);

        vm.prank(OWNER);
        (bool ok,) = address(drop).call{gas: gasLimit}(_sweepData(address(recipient)));

        if (ok) {
            assertEq(address(drop).balance, 0, "succeeded without sweeping");
            assertEq(address(recipient).balance, 3 ether, "succeeded without paying");
            assertEq(recipient.entries(4), 3 ether + 4, "succeeded with the recipient cut short");
        } else {
            assertEq(address(drop).balance, 3 ether, "reverted but moved ETH");
            assertEq(address(recipient).balance, 0);
        }
    }

    /// @dev Whatever gas the claimant sends, a claim is recorded in full or not at all.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_claim_isAllOrNothingAtAnyGas(uint256 gasLimit) public {
        bytes32[] memory proof = _proofFor(0);
        vm.warp(UNLOCK_AT);
        gasLimit = bound(gasLimit, 0, 200_000);

        vm.prank(alice);
        (bool ok,) =
            address(drop).call{gas: gasLimit}(abi.encodeCall(TimeLockMerkleDropH02.claim, (0, leaves[0], proof)));

        if (ok) {
            assertTrue(drop.isClaimed(0));
            _assertRecord(drop, 0, alice, leaves[0], UNLOCK_AT);
        } else {
            _assertUnclaimed(drop, 0);
        }
    }

    /// @dev A recipient that burns everything forwarded leaves 1/64 of the gas: enough to report failure.
    function test_sweep_toAGasBurnerRevertsAndKeepsTheBalance() public {
        GasBurner burner = new GasBurner();
        _fundAndExpire();
        vm.prank(OWNER);
        vm.expectRevert(TimeLockMerkleDropH02.SweepFailed.selector);
        drop.sweepAfterExpiry{gas: 5_000_000}(payable(address(burner)));
        assertEq(address(drop).balance, 3 ether);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(alice));
        assertEq(alice.balance, 3 ether, "the burner must not lock the funds");
    }

    function test_walletGas_sweepToARecipientThatCallsBack() public {
        CallbackRecipient recipient = new CallbackRecipient();
        _fundAndExpire();
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(recipient)));
    }
}
