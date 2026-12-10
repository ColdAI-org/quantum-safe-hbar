// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

interface ITestHtsAllowances {
    function hbarAllowance(address owner, address spender) external view returns (uint256);
}

/// @notice A stand-in for Hedera's account service at 0x16a, for the local EVM
///         tests: HIP-906 `hbarAllowance`, read from the token service
///         stand-in at 0x167.
contract TestHas {
    function hbarAllowance(address owner, address spender) external view returns (int64, int256) {
        return (22, int256(ITestHtsAllowances(address(0x167)).hbarAllowance(owner, spender)));
    }
}
