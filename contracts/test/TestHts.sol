// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

interface ITestHederaAccount {
    function debit(address to, uint256 amount) external;
}

/// @notice A stand-in for Hedera's token service at 0x167, for the local EVM
///         tests: HBAR allowances (as CryptoApproveAllowance or HIP-906
///         `hbarApprove` set them) and the one shape of `cryptoTransfer`
///         Safe Haven sends. The real service runs on testnet and mainnet;
///         this only lets the contract's own logic be tested here. Response
///         codes other than 22 (SUCCESS) are placeholders.
contract TestHts {
    struct AccountAmount {
        address accountID;
        int64 amount;
        bool isApproval;
    }

    struct TransferList {
        AccountAmount[] transfers;
    }

    struct NftTransfer {
        address senderAccountID;
        address receiverAccountID;
        int64 serialNumber;
        bool isApproval;
    }

    struct TokenTransferList {
        address token;
        AccountAmount[] transfers;
        NftTransfer[] nftTransfers;
    }

    struct FixedFee {
        int64 amount;
        address tokenId;
        bool useHbarsForPayment;
        bool useCurrentTokenForPayment;
        address feeCollector;
    }

    struct FractionalFee {
        int64 numerator;
        int64 denominator;
        int64 minimumAmount;
        int64 maximumAmount;
        bool netOfTransfers;
        address feeCollector;
    }

    struct RoyaltyFee {
        int64 numerator;
        int64 denominator;
        int64 amount;
        address tokenId;
        bool useHbarsForPayment;
        address feeCollector;
    }

    /// @notice owner => spender => tinybars.
    mapping(address => mapping(address => uint256)) public hbarAllowance;
    /// @notice Tokens this stand-in treats as HTS tokens, and their fixed fees.
    mapping(address => bool) public isHtsToken;
    mapping(address => uint256) public fixedFees;

    function setToken(address token, bool hts, uint256 fees) external {
        isHtsToken[token] = hts;
        fixedFees[token] = fees;
    }

    /// @notice SUCCESS and the token's fees, or INVALID_TOKEN_ID (167).
    function getTokenCustomFees(address token)
        external
        view
        returns (int64, FixedFee[] memory, FractionalFee[] memory, RoyaltyFee[] memory)
    {
        if (!isHtsToken[token]) return (167, new FixedFee[](0), new FractionalFee[](0), new RoyaltyFee[](0));
        FixedFee[] memory f = new FixedFee[](fixedFees[token]);
        for (uint256 i; i < f.length; i++) {
            f[i] = FixedFee(1, address(0), true, false, msg.sender);
        }
        return (22, f, new FractionalFee[](0), new RoyaltyFee[](0));
    }

    function approveHbar(address spender, uint256 amount) external {
        hbarAllowance[msg.sender][spender] = amount;
    }

    /// @notice One owner debited under the caller's allowance, one account credited.
    function cryptoTransfer(TransferList memory list, TokenTransferList[] memory tokens) external returns (int64) {
        if (tokens.length != 0 || list.transfers.length != 2) return 1;
        AccountAmount memory from = list.transfers[0];
        AccountAmount memory to = list.transfers[1];
        if (from.amount >= 0 || to.amount != -from.amount || !from.isApproval || to.isApproval) return 2;
        uint256 amount = uint256(uint64(to.amount));
        uint256 allowed = hbarAllowance[from.accountID][msg.sender];
        if (allowed < amount) return 3;
        if (from.accountID.balance < amount) return 4;
        hbarAllowance[from.accountID][msg.sender] = allowed - amount;
        ITestHederaAccount(from.accountID).debit(to.accountID, amount);
        return 22;
    }

    function associateToken(address, address) external pure returns (int64) {
        return 22;
    }
}
