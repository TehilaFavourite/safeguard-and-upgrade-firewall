// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title TokenSelectors
/// @notice The five token selectors the outflow rules recognise (ADR 0004 and its Phase 7
///         amendment). Shared, so the guard's pre-filter and GuardPolicy's classifier can't disagree.
library TokenSelectors {
    bytes4 internal constant TRANSFER = 0xa9059cbb; // transfer(address,uint256)
    bytes4 internal constant TRANSFER_FROM = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 internal constant APPROVE = 0x095ea7b3; // approve(address,uint256)
    bytes4 internal constant INCREASE_ALLOWANCE = 0x39509351; // increaseAllowance(address,uint256)
    bytes4 internal constant SET_APPROVAL_FOR_ALL = 0xa22cb465; // setApprovalForAll(address,bool)

    function isRecognised(bytes4 selector) internal pure returns (bool) {
        return selector == TRANSFER || selector == TRANSFER_FROM || selector == APPROVE
            || selector == INCREASE_ALLOWANCE || selector == SET_APPROVAL_FOR_ALL;
    }
}
