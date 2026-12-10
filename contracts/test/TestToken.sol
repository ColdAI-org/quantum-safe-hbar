// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

/// @notice A plain ERC-20 for the local EVM tests, with switches that make
///         transfers return false or revert, as some tokens do.
contract TestToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public mode; // 0: normal, 1: transfers return false, 2: transfers revert

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function setMode(uint8 m) external {
        mode = m;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return _move(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (mode == 0) {
            uint256 a = allowance[from][msg.sender];
            require(a >= amount, "allowance");
            if (a != type(uint256).max) allowance[from][msg.sender] = a - amount;
        }
        return _move(from, to, amount);
    }

    function _move(address from, address to, uint256 amount) private returns (bool) {
        if (mode == 1) return false;
        require(mode != 2, "paused");
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}
