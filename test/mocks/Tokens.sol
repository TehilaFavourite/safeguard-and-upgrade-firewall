// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice The token functions the outflow rules recognise (ADR 0004 amendment), plus
///         `decreaseAllowance`, which is an ordinary call.
interface ITokenCalls {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function increaseAllowance(address spender, uint256 increment) external returns (bool);
    function decreaseAllowance(address spender, uint256 decrement) external returns (bool);
    function setApprovalForAll(address operator, bool approved) external;
}

/// @notice A plain ERC-20 with public mint. `decimals` is a constructor argument.
contract TestToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public immutable decimals;

    constructor(uint8 decimals_) {
        decimals = decimals_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external virtual returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        _move(from, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external virtual returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function increaseAllowance(address spender, uint256 increment) external returns (bool) {
        allowance[msg.sender][spender] += increment;
        return true;
    }

    function decreaseAllowance(address spender, uint256 decrement) external returns (bool) {
        allowance[msg.sender][spender] -= decrement;
        return true;
    }

    function _move(address from, address to, uint256 amount) internal virtual {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @notice `transfer` returns nothing (USDT-style).
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

/// @notice Burns 10% of every transfer.
contract FeeOnTransferToken is TestToken(18) {
    function _move(address from, address to, uint256 amount) internal override {
        uint256 fee = amount / 10;
        balanceOf[from] -= amount;
        balanceOf[to] += amount - fee;
    }
}

/// @notice Reverts on `approve(_, 0)` (BNB-style, ADR 0004 item 7).
contract RevertOnZeroApproveToken is TestToken(18) {
    error ZeroApprove();

    function approve(address spender, uint256 amount) external override returns (bool) {
        if (amount == 0) revert ZeroApprove();
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/// @notice Minimal ERC-721: `transferFrom` shares the ERC-20 selector.
contract TestNft {
    mapping(uint256 => address) public ownerOf;
    mapping(address => mapping(address => bool)) public isApprovedForAll;

    function mint(address to, uint256 id) external {
        ownerOf[id] = to;
    }

    function transferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from, "not owner");
        ownerOf[id] = to;
    }

    function setApprovalForAll(address operator, bool approved) external {
        isApprovedForAll[msg.sender][operator] = approved;
    }
}
