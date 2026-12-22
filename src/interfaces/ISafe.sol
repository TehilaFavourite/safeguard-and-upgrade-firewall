// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ISafe
/// @notice The subset of the Safe v1.5.0 external API that the guard uses. Signatures match
///         lib/safe-smart-account/contracts/interfaces/ at the cited lines.
interface ISafe {
    /// @dev IStorageAccessible.sol:15
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);

    /// @dev IModuleManager.sol:81
    function getModulesPaginated(address start, uint256 pageSize)
        external
        view
        returns (address[] memory array, address next);

    /// @dev IOwnerManager.sol:62
    function getOwners() external view returns (address[] memory);

    /// @dev IOwnerManager.sol:50
    function getThreshold() external view returns (uint256);

    /// @dev IGuardManager.sol:21. Only its selector is used, to recognise the escape path (ADR 0014).
    function setGuard(address guard) external;

    /// @dev IModuleManager.sol:92. Only its selector is used, to recognise the escape path (ADR 0014).
    function setModuleGuard(address moduleGuard) external;

    // Self-calls classified by ADR 0016. Only their selectors are used (ADR 0024).

    /// @dev IModuleManager.sol:25
    function enableModule(address module) external;

    /// @dev IModuleManager.sol:33
    function disableModule(address prevModule, address module) external;

    /// @dev IFallbackManager.sol:21
    function setFallbackHandler(address handler) external;

    /// @dev IOwnerManager.sol:19
    function addOwnerWithThreshold(address owner, uint256 threshold) external;

    /// @dev IOwnerManager.sol:28
    function removeOwner(address prevOwner, address owner, uint256 threshold) external;

    /// @dev IOwnerManager.sol:37
    function swapOwner(address prevOwner, address oldOwner, address newOwner) external;

    /// @dev IOwnerManager.sol:44
    function changeThreshold(uint256 threshold) external;
}
