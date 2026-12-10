// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

/// @notice The parts of the guarded vault (ColdGuardedVault.sol) Safe Haven uses.
interface IColdGuardedVault {
    struct Keys {
        address key0;
        uint64 nonce;
        address key1;
        uint64 lmsBase;
        bytes16 lmsId;
        uint32 tree;
        bytes32 lmsRoot;
    }

    function owner(bytes32 id) external view returns (Keys memory);
    function deposit(bytes32 id) external payable;
    function depositToken(bytes32 id, address token, uint256 amount) external;
}

/// @notice The parts of ERC-20 Safe Haven uses. HTS tokens answer through
///         their ERC-20 facade.
interface IERC20Haven {
    function balanceOf(address who) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

/// @notice Hedera's token service system contract (0x167): the two calls
///         Safe Haven makes.
interface IHederaTokenService {
    struct AccountAmount {
        address accountID;
        int64 amount;
        bool isApproval;
    }

    struct TransferList {
        AccountAmount[] transfers;
    }

    struct NftTransfer {
        address senderAccountID;
        address receiverAccountID;
        int64 serialNumber;
        bool isApproval;
    }

    struct TokenTransferList {
        address token;
        AccountAmount[] transfers;
        NftTransfer[] nftTransfers;
    }

    function cryptoTransfer(TransferList memory transferList, TokenTransferList[] memory tokenTransfers)
        external
        returns (int64 responseCode);

    function associateToken(address account, address token) external returns (int64 responseCode);
}

/// @title Cold Safe Haven
/// @notice The Q-Day sweep into Cold vaults. Before Q-Day, a Hedera account
///         enrolls (its own key signs, as for any transaction) and gives this
///         contract allowances for its HBAR and tokens; nothing moves. When
///         the alarm goes off, anyone can move every enrolled account's HBAR
///         and tokens into the vault wallet it named, where only ML-DSA-87
///         and LMS signatures move them on.
///
///         The alarm goes off once, for good, when:
///         * a canary is emptied: an ECDSA account whose public key is a
///           point found by hashing (`canaryAddress`), so nobody knows its
///           private key and only a broken key can move its HBAR; canaries are
///           committed at deployment as `keccak256(abi.encode(seed, floor))`,
///           public ones with their seeds published, hidden ones revealed only
///           when they trip; or
///         * a quorum of the attesters named at deployment says so.
///
///         Enrollment freezes when the alarm goes off, so a forged signature
///         can no longer point a sweep elsewhere. A sweep only ever moves an
///         account's money into its owner's own vault wallet, so a false
///         alarm costs no money, only the wait to take it out.
/// @dev No owner, no admin key, no upgrade path. HBAR amounts are in tinybars.
///      HBAR moves under the account's HBAR allowance through the token
///      service's `cryptoTransfer` (HIP-336, HIP-906); tokens through their
///      ERC-20 `transferFrom` (HIP-376). Each asset of each account moves in a
///      step of its own: one that cannot move is reported with `Missed` and
///      the rest go on.
contract ColdSafeHaven {
    IColdGuardedVault public immutable vault;
    /// @notice How many attesters raise the alarm together; zero: attesters off.
    uint256 public immutable quorum;

    bytes32 public constant CANARY_DOMAIN = keccak256("cold-quantum/safe-haven/canary/v1");
    /// secp256k1's field prime.
    uint256 internal constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    address internal constant HTS = address(0x167);
    /// Hedera's account service system contract, for HBAR allowances (HIP-906).
    address internal constant HAS = address(0x16a);
    int256 internal constant SUCCESS = 22;
    /// Gas each step leaves behind, so one asset cannot stop the rest.
    uint256 internal constant STEP_RESERVE = 60_000;
    int256 internal constant ALREADY_ASSOCIATED = 194;

    /// @notice When the alarm went off (Unix time); zero until it does.
    uint64 public alarmAt;
    /// @notice What raised it: "canary" or "attesters".
    bytes32 public alarmCause;

    /// @notice Canary commitments: `keccak256(abi.encode(seed, floor))`.
    mapping(bytes32 => bool) public canaries;
    mapping(address => bool) public isAttester;
    mapping(address => bool) public attested;
    uint256 public attestations;

    /// @notice The vault wallet each account's money goes to.
    mapping(address => bytes32) public enrolledIn;

    bool private transient locked;

    event Enrolled(address indexed account, bytes32 indexed wallet);
    event Left(address indexed account);
    event Attested(address indexed attester, bool yes, uint256 attestations);
    event Alarm(bytes32 cause, address by);
    event Evacuated(address indexed account, bytes32 indexed wallet, address indexed token, uint256 amount);
    event Missed(address indexed account, address indexed token);

    error AfterAlarm();
    error BeforeAlarm();
    error UnknownWallet();
    error NotEnrolled();
    error UnknownCanary();
    error CanaryAlive(uint256 balance);
    error NotAttester();
    error AlreadyAttested();
    error BadQuorum();
    error OnlySelf();
    error Reentered();
    error TokenFailed();
    error BadAttesters();
    error NotSweeping();
    error NothingAllowed();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    constructor(
        IColdGuardedVault vault_,
        bytes32[] memory canaryCommitments,
        address[] memory attesters,
        uint256 quorum_
    ) {
        vault = vault_;
        for (uint256 i; i < canaryCommitments.length; i++) {
            canaries[canaryCommitments[i]] = true;
        }
        for (uint256 i; i < attesters.length; i++) {
            address a = attesters[i];
            if (a == address(0) || isAttester[a]) revert BadAttesters();
            isAttester[a] = true;
        }
        if (quorum_ > attesters.length) revert BadQuorum();
        quorum = quorum_;
    }

    /// @dev HBAR arrives here only while a sweep runs, and goes on to the
    ///      vault in the same step; anything sent at another time is refused,
    ///      since nothing could ever take it out again.
    receive() external payable {
        if (!locked) revert NotSweeping();
    }

    // -- enrollment ------------------------------------------------------------

    /// @notice Name the vault wallet this account's HBAR and tokens go to at
    ///         Q-Day. The account itself calls, before the alarm, and gives
    ///         this contract allowances for what should be swept.
    function enroll(bytes32 wallet) external {
        if (alarmAt != 0) revert AfterAlarm();
        if (vault.owner(wallet).key0 == address(0)) revert UnknownWallet();
        enrolledIn[msg.sender] = wallet;
        emit Enrolled(msg.sender, wallet);
    }

    /// @notice Stop being swept. Before the alarm only.
    function leave() external {
        if (alarmAt != 0) revert AfterAlarm();
        delete enrolledIn[msg.sender];
        emit Left(msg.sender);
    }

    // -- the alarm -------------------------------------------------------------

    /// @notice The canary for `seed`: the ECDSA account whose public key has x
    ///         = keccak256(abi.encode(CANARY_DOMAIN, seed, counter)) for the
    ///         first counter that lands on secp256k1, and the even y. A point
    ///         found this way has no known private key.
    function canaryAddress(bytes32 seed) public view returns (address canary) {
        for (uint256 counter; canary == address(0); counter++) {
            uint256 x = uint256(keccak256(abi.encode(CANARY_DOMAIN, seed, counter)));
            if (x >= P) continue;
            uint256 y2 = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
            uint256 y = _expmod(y2, (P + 1) / 4);
            if (mulmod(y, y, P) != y2) continue;
            if (y & 1 == 1) y = P - y;
            canary = address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
        }
    }

    /// @notice Raise the alarm with a canary that holds less than its floor.
    ///         For a hidden canary this also reveals it.
    function tripCanary(bytes32 seed, uint256 floor) external {
        if (!canaries[keccak256(abi.encode(seed, floor))]) revert UnknownCanary();
        uint256 balance = canaryAddress(seed).balance;
        if (balance >= floor) revert CanaryAlive(balance);
        _alarm("canary");
    }

    /// @notice An attester says Q-Day has come; at the quorum the alarm goes off.
    function attest() external {
        if (!isAttester[msg.sender]) revert NotAttester();
        if (attested[msg.sender]) revert AlreadyAttested();
        attested[msg.sender] = true;
        uint256 n = ++attestations;
        emit Attested(msg.sender, true, n);
        if (quorum != 0 && n >= quorum) _alarm("attesters");
    }

    /// @notice An attester takes its word back, while the alarm is still off.
    function withdrawAttestation() external {
        if (alarmAt != 0) revert AfterAlarm();
        if (!attested[msg.sender]) revert NotAttester();
        attested[msg.sender] = false;
        uint256 n = --attestations;
        emit Attested(msg.sender, false, n);
    }

    // -- the sweep -------------------------------------------------------------

    /// @notice Move an enrolled account's HBAR (`hbar` tinybars; zero for all
    ///         it holds) and its balance of each of `tokens` into its vault
    ///         wallet, through the allowances it gave this contract. Anyone may
    ///         after the alarm; the account itself at any time.
    function evacuate(address account, uint256 hbar, address[] calldata tokens) external nonReentrant {
        if (alarmAt == 0 && msg.sender != account) revert BeforeAlarm();
        bytes32 wallet = enrolledIn[account];
        if (wallet == 0) revert NotEnrolled();
        _sweep(account, wallet, address(0), hbar);
        for (uint256 i; i < tokens.length; i++) {
            _sweep(account, wallet, tokens[i], 0);
        }
    }

    /// @notice After the alarm: all the HBAR of many accounts at once.
    ///         Accounts that are not enrolled are skipped.
    function evacuateMany(address[] calldata accounts) external nonReentrant {
        if (alarmAt == 0) revert BeforeAlarm();
        for (uint256 i; i < accounts.length; i++) {
            bytes32 wallet = enrolledIn[accounts[i]];
            if (wallet != 0) _sweep(accounts[i], wallet, address(0), 0);
        }
    }

    /// @dev One asset of one account, called by this contract on itself so
    ///      that a failure undoes this step alone. Returns what reached the vault.
    function move(address account, bytes32 wallet, address token, uint256 want) external returns (uint256) {
        if (msg.sender != address(this)) revert OnlySelf();
        return token == address(0) ? _moveHbar(account, wallet, want) : _moveToken(account, wallet, token);
    }

    /// @notice On Hedera, associate this contract with an HTS token so that it
    ///         can pass it on. Anyone may call, and pays for it.
    function associate(address token) external {
        (bool ok, bytes memory ret) = HTS.call(abi.encodeCall(IHederaTokenService.associateToken, (address(this), token)));
        int256 code = ok && ret.length >= 32 ? abi.decode(ret, (int256)) : int256(-1);
        if (code != SUCCESS && code != ALREADY_ASSOCIATED) revert TokenFailed();
    }

    // -- internals -------------------------------------------------------------

    function _alarm(bytes32 cause) private {
        if (alarmAt != 0) return;
        alarmAt = uint64(block.timestamp);
        alarmCause = cause;
        emit Alarm(cause, msg.sender);
    }

    function _sweep(address account, bytes32 wallet, address token, uint256 want) private {
        uint256 g = gasleft();
        if (g <= STEP_RESERVE) {
            emit Missed(account, token);
            return;
        }
        try this.move{gas: g - STEP_RESERVE}(account, wallet, token, want) returns (uint256 moved) {
            if (moved != 0) emit Evacuated(account, wallet, token, moved);
        } catch {
            emit Missed(account, token);
        }
    }

    function _moveHbar(address account, bytes32 wallet, uint256 want) private returns (uint256) {
        uint256 balance = account.balance;
        uint256 amount = balance;
        if (want != 0 && want < amount) amount = want;
        uint256 allowed = _hbarAllowance(account);
        if (allowed < amount) amount = allowed;
        if (amount > uint256(uint64(type(int64).max))) amount = uint256(uint64(type(int64).max));
        if (amount == 0) {
            if (balance != 0) revert NothingAllowed();
            return 0;
        }
        IHederaTokenService.AccountAmount[] memory moves = new IHederaTokenService.AccountAmount[](2);
        moves[0] = IHederaTokenService.AccountAmount(account, -int64(uint64(amount)), true);
        moves[1] = IHederaTokenService.AccountAmount(address(this), int64(uint64(amount)), false);
        uint256 before = address(this).balance;
        (bool ok, bytes memory ret) = HTS.call(
            abi.encodeCall(
                IHederaTokenService.cryptoTransfer,
                (IHederaTokenService.TransferList(moves), new IHederaTokenService.TokenTransferList[](0))
            )
        );
        if (!ok || ret.length < 32 || abi.decode(ret, (int256)) != SUCCESS) revert TokenFailed();
        uint256 received = address(this).balance - before;
        vault.deposit{value: received}(wallet);
        return received;
    }

    function _moveToken(address account, bytes32 wallet, address token) private returns (uint256) {
        IERC20Haven t = IERC20Haven(token);
        uint256 amount = t.balanceOf(account);
        uint256 allowed = t.allowance(account, address(this));
        if (allowed < amount) amount = allowed;
        if (amount == 0) return 0;
        uint256 before = t.balanceOf(address(this));
        _call(token, abi.encodeCall(IERC20Haven.transferFrom, (account, address(this), amount)));
        uint256 received = t.balanceOf(address(this)) - before;
        _call(token, abi.encodeCall(IERC20Haven.approve, (address(vault), received)));
        vault.depositToken(wallet, token, received);
        return received;
    }

    /// @dev What `account` lets this contract move (HIP-906 `hbarAllowance`
    ///      at 0x16a); everything, if the network does not say.
    function _hbarAllowance(address account) private returns (uint256) {
        (bool ok, bytes memory ret) =
            HAS.call(abi.encodeWithSignature("hbarAllowance(address,address)", account, address(this)));
        if (!ok || ret.length < 64) return type(uint256).max;
        (int256 code, int256 amount) = abi.decode(ret, (int256, int256));
        if (code != SUCCESS || amount < 0) return type(uint256).max;
        return uint256(amount);
    }

    /// @dev A token call that must succeed: it may return nothing or true.
    function _call(address token, bytes memory data) private {
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length > 0 && (ret.length < 32 || abi.decode(ret, (uint256)) != 1))) revert TokenFailed();
    }

    function _expmod(uint256 base, uint256 exponent) private view returns (uint256) {
        (bool ok, bytes memory out) =
            address(0x05).staticcall(abi.encode(uint256(32), uint256(32), uint256(32), base, exponent, P));
        require(ok && out.length == 32);
        return abi.decode(out, (uint256));
    }
}
