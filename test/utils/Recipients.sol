// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH02} from "../../src/TimeLockMerkleDropH02.sol";

/// @dev Refuses every ETH transfer.
contract Refuser {
    receive() external payable {
        revert("refused");
    }
}

/// @dev Burns all the gas it is forwarded.
contract GasBurner {
    receive() external payable {
        assembly ("memory-safe") {
            invalid()
        }
    }
}

/// @dev Does real work on receipt, so a sweep to it needs far more gas than a sweep to a wallet.
contract BookkeepingRecipient {
    event Booked(address indexed from, uint256 amount, uint256 entries);

    uint256[] public entries;

    receive() external payable {
        for (uint256 i; i < 5; ++i) {
            entries.push(msg.value + i);
        }
        emit Booked(msg.sender, msg.value, entries.length);
    }
}

/// @dev Sends half of what it is paid straight back to the payer, from inside the payment.
contract Boomerang {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value / 2}("");
        require(ok, "return refused");
    }
}

/// @dev Uses the payment to call back into the drop: a second sweep, then a claim. Keeps the results.
contract CallbackRecipient {
    bytes32 internal constant PRODUCTION_ROOT = 0x2789c1024f4c00c579c435adf278769e2c8b386d15c0f19fdaf6175cc9311923;

    uint256 public payments;
    bool public sweepSucceeded;
    bool public claimSucceeded;
    bytes4 public sweepError;
    bytes4 public claimError;
    uint256 public balanceSeen;

    receive() external payable {
        ++payments;
        TimeLockMerkleDropH02 drop = TimeLockMerkleDropH02(payable(msg.sender));
        balanceSeen = msg.sender.balance;
        try drop.sweepAfterExpiry(payable(address(this))) {
            sweepSucceeded = true;
        } catch (bytes memory reason) {
            sweepError = bytes4(reason);
        }
        try drop.claim(77, PRODUCTION_ROOT, new bytes32[](0)) {
            claimSucceeded = true;
        } catch (bytes memory reason) {
            claimError = bytes4(reason);
        }
    }
}

/// @dev Pushes ETH into `target` without running its code.
contract ForceFeeder {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @dev Stands in for the launch factory: deploys init code with CREATE2, in one call.
contract Create2Factory {
    function deploy(bytes memory initCode, bytes32 salt) external payable returns (address created) {
        assembly ("memory-safe") {
            created := create2(callvalue(), add(initCode, 32), mload(initCode), salt)
        }
    }
}
