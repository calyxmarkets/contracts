// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IAggregatorV3} from "./interfaces/IPrivacyBaskets.sol";
import {PrivacyBasket} from "./PrivacyBasket.sol";
import {PrivacyBasketFactory} from "./PrivacyBasketFactory.sol";

interface IPrivacyVaultAdmin {
    function admin() external view returns (address);
    function pause() external;
    function unpause() external;
    function setAdmin(address a) external;
    function setGuardian(address g) external;
}

/// @title PublicBasketCreator
/// @notice Lets anyone create a Privacy Basket (D25). It becomes the vault's admin, so the existing factory accepts its
///         calls; the owner keeps every other admin power through it (pause, unpause, guardian, and handing admin back).
/// @dev Safety rests on the allowlist: a basket may only hold tokens the owner listed, each with the Chainlink feed the
///      owner chose for it. A creator therefore cannot bring a fake token or a feed they control, which is what could
///      otherwise mis-price a settlement against the vault's shared USDG. Quantities are computed here from Chainlink so
///      one unit is worth UNIT_USD dollars at creation, the slippage bound is fixed, and a creation fee in USDG (sent to
///      the treasury) makes spam baskets cost money. Creating a basket moves no user funds.
contract PublicBasketCreator {
    using SafeERC20 for IERC20;

    uint256 public constant UNIT_USD = 100;
    uint256 public constant SLIP_BPS = 100;
    uint256 public constant MAX_COMPONENTS = 10;
    uint256 public constant MIN_WEIGHT = 5; // percent
    uint256 public constant MAX_FEE = 1_000e6; // 1,000 USDG
    uint256 public constant MAX_FEED_AGE = 2 days;

    PrivacyBasketFactory public immutable factory;
    IPrivacyVaultAdmin public immutable vault;
    IERC20 public immutable usdg;
    address public immutable treasury;

    address public owner;
    address public pendingOwner;
    uint256 public creationFee;
    bool public open; // owner can stop public creation without touching the vault

    struct Listing {
        address feed;
        uint32 maxAge;
    }

    mapping(address => Listing) public listing; // token -> its Chainlink feed; feed == 0 means not listed
    address[] internal _listed;

    error NotOwner();
    error NotPendingOwner();
    error Closed();
    error BadParams();
    error NotListed(address token);
    error StaleFeed(address feed);

    event TokenListed(address indexed token, address feed, uint32 maxAge);
    event TokenUnlisted(address indexed token);
    event FeeChanged(uint256 fee);
    event OpenChanged(bool open);
    event OwnershipTransferStarted(address indexed to);
    event OwnershipTransferred(address indexed to);
    event PublicBasketCreated(uint256 indexed basketId, address indexed basket, address indexed creator, uint256 fee);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address factory_, address owner_, address treasury_, uint256 fee_) {
        if (factory_ == address(0) || owner_ == address(0) || treasury_ == address(0) || fee_ > MAX_FEE) revert BadParams();
        factory = PrivacyBasketFactory(factory_);
        vault = IPrivacyVaultAdmin(address(PrivacyBasketFactory(factory_).vault()));
        usdg = IERC20(IPrivacyVaultUsdg(address(vault)).usdg());
        treasury = treasury_;
        owner = owner_;
        creationFee = fee_;
        open = true;
    }

    // ================================================================== public

    /// @notice Create a basket from listed tokens. `weights` are percent, each at least MIN_WEIGHT, summing to 100.
    ///         Pays `creationFee` USDG to the treasury (approve this contract first). Reverts if any feed is stale, for
    ///         example when stock markets are closed.
    function create(string calldata name, string calldata symbol, address[] calldata tokens, uint256[] calldata weights)
        external
        returns (uint256 basketId, address basket)
    {
        if (!open && msg.sender != owner) revert Closed();
        uint256 n = tokens.length;
        if (n == 0 || n > MAX_COMPONENTS || weights.length != n) revert BadParams();
        if (!_okText(bytes(name), 2, 32, false) || !_okText(bytes(symbol), 2, 8, true)) revert BadParams();

        uint256[] memory qty = new uint256[](n);
        PrivacyBasket.FeedConfig[] memory feeds = new PrivacyBasket.FeedConfig[](n);
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            Listing memory l = listing[tokens[i]];
            if (l.feed == address(0)) revert NotListed(tokens[i]);
            if (weights[i] < MIN_WEIGHT) revert BadParams();
            sum += weights[i];
            (uint256 price, uint8 fdec) = _price(l);
            uint8 tdec = IERC20Metadata(tokens[i]).decimals();
            // base units so that this slice is worth UNIT_USD * weight% dollars today (same formula as the deploy script)
            qty[i] = UNIT_USD * weights[i] * (10 ** (uint256(tdec) + fdec)) / (100 * price);
            if (qty[i] == 0) revert BadParams();
            feeds[i] = PrivacyBasket.FeedConfig(l.feed, l.maxAge);
        }
        if (sum != 100) revert BadParams();

        uint256 fee = msg.sender == owner ? 0 : creationFee;
        if (fee != 0) usdg.safeTransferFrom(msg.sender, treasury, fee);
        // The basket constructor rejects duplicate tokens and USDG itself.
        (basketId, basket) = factory.create(name, symbol, tokens, qty, feeds, SLIP_BPS);
        emit PublicBasketCreated(basketId, basket, msg.sender, fee);
    }

    function listedTokens() external view returns (address[] memory) {
        return _listed;
    }

    // ================================================================== owner

    function list(address token, address feed, uint32 maxAge) external onlyOwner {
        if (token == address(0) || token == address(usdg) || token.code.length == 0) revert BadParams();
        if (feed.code.length == 0 || maxAge == 0 || maxAge > MAX_FEED_AGE) revert BadParams();
        if (IAggregatorV3(feed).decimals() > 18) revert BadParams();
        if (listing[token].feed == address(0)) _listed.push(token);
        listing[token] = Listing(feed, maxAge);
        emit TokenListed(token, feed, maxAge);
    }

    /// @dev Stops new baskets from using the token; baskets already created keep working unchanged.
    function unlist(address token) external onlyOwner {
        if (listing[token].feed == address(0)) revert NotListed(token);
        delete listing[token];
        uint256 n = _listed.length;
        for (uint256 i; i < n; ++i) {
            if (_listed[i] == token) {
                _listed[i] = _listed[n - 1];
                _listed.pop();
                break;
            }
        }
        emit TokenUnlisted(token);
    }

    function setFee(uint256 fee) external onlyOwner {
        if (fee > MAX_FEE) revert BadParams();
        creationFee = fee;
        emit FeeChanged(fee);
    }

    function setOpen(bool o) external onlyOwner {
        open = o;
        emit OpenChanged(o);
    }

    function pauseVault() external onlyOwner {
        vault.pause();
    }

    function unpauseVault() external onlyOwner {
        vault.unpause();
    }

    function setVaultGuardian(address g) external onlyOwner {
        vault.setGuardian(g);
    }

    /// @notice Give the vault's admin role to another address (for example back to the owner, or to a new creator).
    function handBackAdmin(address a) external onlyOwner {
        vault.setAdmin(a);
    }

    function transferOwnership(address to) external onlyOwner {
        pendingOwner = to;
        emit OwnershipTransferStarted(to);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner || msg.sender == address(0)) revert NotPendingOwner();
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(msg.sender);
    }

    // ================================================================== internal

    function _price(Listing memory l) internal view returns (uint256 price, uint8 d) {
        d = IAggregatorV3(l.feed).decimals();
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) = IAggregatorV3(l.feed).latestRoundData();
        if (answer <= 0 || updatedAt == 0 || answeredInRound < roundId || updatedAt > block.timestamp) revert StaleFeed(l.feed);
        if (block.timestamp - updatedAt > l.maxAge) revert StaleFeed(l.feed);
        price = uint256(answer);
    }

    /// @dev Printable ASCII only, so names and symbols cannot carry control characters or look-alike Unicode into the
    ///      app. Symbols: A-Z and 0-9.
    function _okText(bytes memory s, uint256 minLen, uint256 maxLen, bool symbol) internal pure returns (bool) {
        if (s.length < minLen || s.length > maxLen) return false;
        for (uint256 i; i < s.length; ++i) {
            bytes1 c = s[i];
            if (symbol) {
                if (!((c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39))) return false;
            } else if (c < 0x20 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }
}

interface IPrivacyVaultUsdg {
    function usdg() external view returns (address);
}
