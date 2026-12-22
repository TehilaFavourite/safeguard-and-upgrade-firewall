// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {SafeFirewallGuard} from "../../src/SafeFirewallGuard.sol";
import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";

/// @notice I1.2 (ERC-165), symbolic. Minimal setup: supportsInterface is pure and depends only on
///         its argument, so no Safe is deployed and no cheatcodes run in setUp.
contract ERC165Halmos is Test {
    // Interface IDs as documented in the installed Safe source.
    bytes4 internal constant TRANSACTION_GUARD_ID = 0xe6d7a83a; // GuardManager.sol:55
    bytes4 internal constant MODULE_GUARD_ID = 0x58401ed8; // ModuleManager.sol:44
    bytes4 internal constant ERC165_ID = 0x01ffc9a7; // GuardManager.sol:56

    SafeFirewallGuard internal guard;

    function setUp() public {
        ISafeFirewallGuard.FirewallConfig memory cfg = ISafeFirewallGuard.FirewallConfig({
            safe: address(0x1001),
            singleton: address(0x1002),
            multiSendCallOnly: address(0x1003),
            permit2: address(0x1004),
            guardian: address(0x1005),
            policy: address(new GuardPolicy())
        });
        guard = new SafeFirewallGuard(cfg);
    }

    function check_ERC165_RejectsOtherIds(bytes4 id) public view {
        vm.assume(id != TRANSACTION_GUARD_ID && id != MODULE_GUARD_ID && id != ERC165_ID);
        assert(!guard.supportsInterface(id));
    }
}
