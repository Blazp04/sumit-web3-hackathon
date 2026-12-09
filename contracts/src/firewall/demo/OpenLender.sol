// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DemoToken} from "./DemoToken.sol";
import {LenderCore} from "./LenderCore.sol";
import {SpotPool} from "./SpotPool.sol";

/// @title OpenLender
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev `LenderCore` with no protection: the unprotected twin of `GuardedLender`. The spot-price
///      defect documented in `LenderCore` is exploitable here.
contract OpenLender is LenderCore {
    constructor(DemoToken collateral, SpotPool pool) LenderCore(collateral, pool) {}
}
