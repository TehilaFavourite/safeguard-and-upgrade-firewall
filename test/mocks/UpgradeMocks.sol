// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice One upgrade authority that exposes every selector of table T (ADR 0006 Phase 8
///         amendment). It plays a UUPS/transparent proxy, a ProxyAdmin, a beacon and an
///         AccessControl contract at once, so one registration covers every T selector. Only
///         `controller` (the Safe) may call it. It records the last call so tests can assert it ran.
contract UpgradeAuthority {
    address public immutable controller;
    address public implementation;
    address public admin;
    address public owner;
    address public pendingDefaultAdmin;
    bytes public lastInit;
    bytes4 public lastSelector;
    uint256 public calls;
    bool public failing;
    mapping(bytes32 role => mapping(address account => bool)) public hasRole;
    mapping(address proxy => address) public proxyImplementation;
    mapping(address proxy => address) public proxyAdmin;

    error NotController(address caller);
    error Failing();

    constructor(address controller_) {
        controller = controller_;
        owner = controller_;
    }

    modifier onlyController() {
        if (msg.sender != controller) revert NotController(msg.sender);
        if (failing) revert Failing();
        lastSelector = msg.sig;
        calls++;
        _;
    }

    /// @dev Not in T. While set, every T call reverts, to test "consumed on success only". A flag
    ///      cleared inside the reverting call would be rolled back with it, so the test clears it.
    function setFailing(bool f) external {
        failing = f;
    }

    function upgradeTo(address impl) external onlyController {
        implementation = impl;
    }

    function upgradeToAndCall(address impl, bytes calldata data) external payable onlyController {
        implementation = impl;
        lastInit = data;
    }

    function upgrade(address proxy, address impl) external onlyController {
        proxyImplementation[proxy] = impl;
    }

    function upgradeAndCall(address proxy, address impl, bytes calldata data) external payable onlyController {
        proxyImplementation[proxy] = impl;
        lastInit = data;
    }

    function changeAdmin(address newAdmin) external onlyController {
        admin = newAdmin;
    }

    function changeProxyAdmin(address proxy, address newAdmin) external onlyController {
        proxyAdmin[proxy] = newAdmin;
    }

    function transferOwnership(address newOwner) external onlyController {
        owner = newOwner;
    }

    function grantRole(bytes32 role, address account) external onlyController {
        hasRole[role][account] = true;
    }

    function beginDefaultAdminTransfer(address newAdmin) external onlyController {
        pendingDefaultAdmin = newAdmin;
    }

    function renounceOwnership() external onlyController {
        owner = address(0);
    }

    function renounceRole(bytes32 role, address account) external onlyController {
        hasRole[role][account] = false;
    }
}

/// @notice Two implementations with different code, so their `extcodehash` differs.
contract ImplV2 {
    function version() external pure returns (uint256) {
        return 2;
    }
}

contract ImplV3 {
    function version() external pure returns (uint256) {
        return 3;
    }

    function extra() external pure returns (bytes32) {
        return keccak256("v3");
    }
}

/// @notice A migration contract that, like `SafeMigration.migrateSingleton()`
///         (lib/safe-smart-account/contracts/libraries/SafeMigration.sol:71-74), writes the
///         singleton slot, and then also clears the module guard slot. Run by DelegateCall.
contract MigrationAlsoClearsModuleGuard {
    // keccak256("module_manager.module_guard.address"), lib/safe-smart-account/contracts/base/ModuleManager.sol:65
    bytes32 internal constant MODULE_GUARD_SLOT = 0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947;
    address public immutable newSingleton;

    constructor(address newSingleton_) {
        newSingleton = newSingleton_;
    }

    function migrateSingleton() external {
        address s = newSingleton;
        bytes32 slot = MODULE_GUARD_SLOT;
        assembly ("memory-safe") {
            sstore(0, s)
            sstore(slot, 0)
        }
    }
}
