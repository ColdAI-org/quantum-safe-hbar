// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

/// @notice A Hedera account for the local EVM tests. `key` stands for the
///         account's Ed25519 or ECDSA key: whoever holds it signs the
///         account's transactions (`exec`), a thief who broke it included.
///         The token service stand-in at 0x167 moves its HBAR under an
///         allowance (`debit`), as the network does.
contract TestHederaAccount {
    address public immutable key;
    address internal constant HTS = address(0x167);

    constructor(address key_) payable {
        key = key_;
    }

    receive() external payable {}

    /// @notice A transaction the account's key signs.
    function exec(address target, uint256 value, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == key, "not the key");
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }

    /// @notice HBAR moved by the network under an allowance.
    function debit(address to, uint256 amount) external {
        require(msg.sender == HTS, "not the token service");
        (bool ok,) = to.call{value: amount}("");
        require(ok, "credit failed");
    }
}
