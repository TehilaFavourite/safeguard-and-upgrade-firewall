// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title UpgradeSelectors
/// @notice The upgrade-class selector table T (ADR 0006 Phase 8 amendment, 8.Q3). One library for
///         both contracts (8.Q6): the guard compiles in `isUpgradeClass` as its pre-filter, and
///         GuardPolicy compiles in `shape` for the canonical check. Each selector was checked with
///         `cast sig`; the output is in ADR 0006.
library UpgradeSelectors {
    bytes4 internal constant UPGRADE_TO = 0x3659cfe6; // upgradeTo(address): UUPS, transparent, beacon
    bytes4 internal constant UPGRADE_TO_AND_CALL = 0x4f1ef286; // upgradeToAndCall(address,bytes)
    bytes4 internal constant ADMIN_UPGRADE = 0x99a88ec4; // upgrade(address,address): ProxyAdmin
    bytes4 internal constant ADMIN_UPGRADE_AND_CALL = 0x9623609d; // upgradeAndCall(address,address,bytes)
    bytes4 internal constant CHANGE_ADMIN = 0x8f283970; // changeAdmin(address)
    bytes4 internal constant CHANGE_PROXY_ADMIN = 0x7eff275e; // changeProxyAdmin(address,address)
    bytes4 internal constant TRANSFER_OWNERSHIP = 0xf2fde38b; // transferOwnership(address)
    bytes4 internal constant GRANT_ROLE = 0x2f2ff15d; // grantRole(bytes32,address)
    bytes4 internal constant BEGIN_DEFAULT_ADMIN_TRANSFER = 0x634e93da; // beginDefaultAdminTransfer(address)
    bytes4 internal constant RENOUNCE_OWNERSHIP = 0x715018a6; // renounceOwnership()
    bytes4 internal constant RENOUNCE_ROLE = 0x36568abe; // renounceRole(bytes32,address)

    uint256 internal constant COUNT = 11;

    /// @notice Every selector in T. `isUpgradeClass` is defined from this list, so the pre-filter
    ///         can't drift from the table.
    function all() internal pure returns (bytes4[COUNT] memory) {
        return [
            UPGRADE_TO,
            UPGRADE_TO_AND_CALL,
            ADMIN_UPGRADE,
            ADMIN_UPGRADE_AND_CALL,
            CHANGE_ADMIN,
            CHANGE_PROXY_ADMIN,
            TRANSFER_OWNERSHIP,
            GRANT_ROLE,
            BEGIN_DEFAULT_ADMIN_TRANSFER,
            RENOUNCE_OWNERSHIP,
            RENOUNCE_ROLE
        ];
    }

    function isUpgradeClass(bytes4 selector) internal pure returns (bool) {
        bytes4[COUNT] memory table = all();
        for (uint256 i = 0; i < COUNT; i++) {
            if (table[i] == selector) return true;
        }
        return false;
    }

    /// @notice The canonical argument layout of a T selector (8.Q2).
    /// @return known False for a selector outside T.
    /// @return headWords The number of head words after the selector.
    /// @return addressMask Bit `i` set: head word `i` is an address and must be a clean word.
    /// @return implWord The implementation's head word plus one, or 0 if the selector has none.
    /// @return dynamic True if the last head word is a `bytes` offset, with the tail after the head.
    function shape(bytes4 selector)
        internal
        pure
        returns (bool known, uint256 headWords, uint256 addressMask, uint256 implWord, bool dynamic)
    {
        if (selector == UPGRADE_TO) return (true, 1, 1, 1, false);
        if (selector == UPGRADE_TO_AND_CALL) return (true, 2, 1, 1, true);
        if (selector == ADMIN_UPGRADE) return (true, 2, 3, 2, false);
        if (selector == ADMIN_UPGRADE_AND_CALL) return (true, 3, 3, 2, true);
        if (selector == CHANGE_ADMIN || selector == TRANSFER_OWNERSHIP || selector == BEGIN_DEFAULT_ADMIN_TRANSFER) {
            return (true, 1, 1, 0, false);
        }
        if (selector == CHANGE_PROXY_ADMIN) return (true, 2, 3, 0, false);
        if (selector == GRANT_ROLE || selector == RENOUNCE_ROLE) return (true, 2, 2, 0, false);
        if (selector == RENOUNCE_OWNERSHIP) return (true, 0, 0, 0, false);
        return (false, 0, 0, 0, false);
    }
}
