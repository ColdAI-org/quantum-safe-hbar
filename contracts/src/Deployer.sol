// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

/// @title Deployer
/// @notice Deploys contracts whose creation code is larger than Hedera
///         accepts in a single contract-creation transaction (24 KB). The
///         creation code arrives as call data (up to 128 KB) and runs here.
contract Deployer {
    event Deployed(address indexed addr, bytes32 indexed codeHash);

    error CreateFailed();

    function deploy(bytes calldata initcode) external returns (address a) {
        bytes memory code = initcode;
        assembly ("memory-safe") {
            a := create(0, add(code, 32), mload(code))
        }
        if (a == address(0)) revert CreateFailed();
        emit Deployed(a, a.codehash);
    }
}
