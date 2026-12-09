// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DemoToken} from "./DemoToken.sol";
import {SpotPool} from "./SpotPool.sol";

/// @title LenderCore
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev A minimal lending market: suppliers provide ETH, borrowers post `DemoToken` collateral
///      and borrow ETH against half of its value. There is no interest and no liquidation; the
///      fixture exists to show one thing. It is the business logic of the two demo twins:
///      `OpenLender` runs it as it is, `GuardedLender` runs the same code behind
///      `BreachZeroGuard`.
///
///      The contract contains one deliberate, documented defect: collateral is valued at the
///      SPOT price of `SpotPool` (`collateralPrice`). Whoever can move the pool for one
///      transaction, with a flash loan for instance, can borrow against collateral that is worth
///      a fraction of the loan and walk away from the debt.
abstract contract LenderCore {
    /// @notice Share of the collateral value that can be borrowed.
    uint256 public constant LTV_BPS = 5_000;
    uint256 internal constant BPS = 10_000;
    uint256 internal constant WAD = 1e18;

    /// @notice Scope of everything that changes a borrower's position.
    bytes32 public constant SCOPE_BORROW = "borrowing";
    /// @notice Scope of the suppliers' side.
    bytes32 public constant SCOPE_SUPPLY = "supply";

    DemoToken public immutable COLLATERAL;
    SpotPool public immutable POOL;

    mapping(address => uint256) public suppliedOf;
    uint256 public totalSupplied;
    mapping(address => uint256) public collateralOf;
    uint256 public totalCollateral;
    mapping(address => uint256) public debtOf;
    uint256 public totalDebt;

    event Supplied(address indexed supplier, uint256 amount);
    event SupplyWithdrawn(address indexed supplier, uint256 amount);
    event CollateralPosted(address indexed borrower, uint256 amount);
    event CollateralWithdrawn(address indexed borrower, uint256 amount);
    event Borrowed(address indexed borrower, uint256 amount, uint256 price);
    event Repaid(address indexed borrower, uint256 amount);

    error ZeroAmount();
    error InsufficientSupply();
    error InsufficientLiquidity();
    error InsufficientCollateral();
    error BorrowLimitExceeded(uint256 debt, uint256 limit);
    error RepayExceedsDebt();
    error TransferFailed();

    /// @dev Protection of a function. Nothing here; the guarded twin overrides it.
    modifier protect(bytes32 scope) virtual {
        _;
    }

    constructor(DemoToken collateral, SpotPool pool) {
        COLLATERAL = collateral;
        POOL = pool;
    }

    // ------------------------------------------------------------------ suppliers

    function supply() external payable protect(SCOPE_SUPPLY) {
        if (msg.value == 0) revert ZeroAmount();
        suppliedOf[msg.sender] += msg.value;
        totalSupplied += msg.value;
        emit Supplied(msg.sender, msg.value);
    }

    /// @notice Takes back `amount` of the caller's supplied ETH, if that much is not lent out.
    function withdraw(uint256 amount) external protect(SCOPE_SUPPLY) {
        if (amount == 0) revert ZeroAmount();
        if (suppliedOf[msg.sender] < amount) revert InsufficientSupply();
        if (address(this).balance < amount) revert InsufficientLiquidity();
        suppliedOf[msg.sender] -= amount;
        totalSupplied -= amount;
        emit SupplyWithdrawn(msg.sender, amount);
        _send(msg.sender, amount);
    }

    // ------------------------------------------------------------------ borrowers

    /// @notice Posts `amount` of the collateral token (approved beforehand).
    function postCollateral(uint256 amount) external protect(SCOPE_BORROW) {
        if (amount == 0) revert ZeroAmount();
        collateralOf[msg.sender] += amount;
        totalCollateral += amount;
        emit CollateralPosted(msg.sender, amount);
        if (!COLLATERAL.transferFrom(msg.sender, address(this), amount)) revert TransferFailed();
    }

    function withdrawCollateral(uint256 amount) external protect(SCOPE_BORROW) {
        if (amount == 0) revert ZeroAmount();
        if (collateralOf[msg.sender] < amount) revert InsufficientCollateral();
        collateralOf[msg.sender] -= amount;
        totalCollateral -= amount;
        uint256 limit = borrowLimit(msg.sender);
        if (debtOf[msg.sender] > limit) revert BorrowLimitExceeded(debtOf[msg.sender], limit);
        emit CollateralWithdrawn(msg.sender, amount);
        if (!COLLATERAL.transfer(msg.sender, amount)) revert TransferFailed();
    }

    function borrow(uint256 amount) external protect(SCOPE_BORROW) {
        if (amount == 0) revert ZeroAmount();
        if (address(this).balance < amount) revert InsufficientLiquidity();
        uint256 debt = debtOf[msg.sender] + amount;
        uint256 limit = borrowLimit(msg.sender);
        if (debt > limit) revert BorrowLimitExceeded(debt, limit);
        debtOf[msg.sender] = debt;
        totalDebt += amount;
        emit Borrowed(msg.sender, amount, collateralPrice());
        _send(msg.sender, amount);
    }

    /// @notice Repays `msg.value` of the caller's debt.
    function repay() external payable protect(SCOPE_BORROW) {
        if (msg.value == 0) revert ZeroAmount();
        if (msg.value > debtOf[msg.sender]) revert RepayExceedsDebt();
        debtOf[msg.sender] -= msg.value;
        totalDebt -= msg.value;
        emit Repaid(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ pricing

    /// @notice Wei of ETH one whole collateral token is taken to be worth.
    /// @dev DELIBERATE DEFECT: this is the pool's spot price, which one large swap can move.
    function collateralPrice() public view returns (uint256) {
        return POOL.spotPrice();
    }

    /// @notice The most ETH `account` may owe against its collateral at `collateralPrice()`.
    function borrowLimit(address account) public view returns (uint256) {
        return _limitAt(account, collateralPrice());
    }

    function _limitAt(address account, uint256 price) internal view returns (uint256) {
        return (((collateralOf[account] * price) / WAD) * LTV_BPS) / BPS;
    }

    function _send(address to, uint256 amount) internal {
        (bool ok, bytes memory reason) = to.call{value: amount}("");
        if (!ok) {
            if (reason.length == 0) revert TransferFailed();
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
    }
}
