// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

import {LMS} from "./LMS.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";

/// @notice The ML-DSA-87 verifier (FIPS 204, category 5): ColdMLDSA87.sol.
interface IMLDSA87Verifier {
    function verify(address key0, address key1, bytes calldata m, bytes calldata sig, bytes calldata ctx)
        external
        view
        returns (bool);
}

/// @notice The parts of ERC-20 the vault uses. On Hedera, HTS tokens such as
///         USDC answer through this facade.
interface IERC20Min {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// @title Cold Quantum guarded vault
/// @notice Holds HBAR and tokens like the Cold Quantum vault (two
///         post-quantum signatures, ML-DSA-87 and LMS, for everything), and
///         adds time and a second person against stolen recovery words:
///
///         * The owner's requests wait out a delay before anyone can release
///           them. A guardian can cancel them while they wait.
///         * Owner and guardian signing together act at once.
///         * An escape request waits longer, and only the owner can cancel it,
///           so a guardian who cancels everything cannot hold the money
///           forever.
///         * A rotation of the owner's keys voids every pending request,
///           so once owner and guardian move to fresh keys, nothing a thief
///           queued with the old ones can ever run.
///         * The owner alone can fund its next gas key only up to a daily
///           allowance, so refills cannot be used to skip the delay; and the
///           last LMS keys of every tree are kept for owner and guardian
///           together (and the guardian's last two for its own rotation), so
///           nobody can use them all up and freeze the wallet.
///
///         The guardian is a key set of its own (ML-DSA-87 and LMS), held by
///         another person or device. It can cancel and co-sign; it can never
///         move money or change keys alone. There is no recovery by the
///         guardian: lost words come back through DeRec, off-chain.
/// @dev No owner, no admin key, no upgrade path. HBAR amounts are in tinybars.
///      Every signature check moves its signer's nonce on, and once both
///      signatures of a signer check out nothing reverts: LMS keys are
///      one-time keys, so a published signature must never be followed by a
///      different one under the same key. Failures after that point are
///      reported with `Failed`. Every call out keeps a gas reserve and copies
///      at most one word of what comes back, so no callee can make a signed
///      step revert. Every LMS tree's identifier is fixed by the wallet, the
///      signer's role and the tree's number (`lmsIdFor`), so a tree can never
///      be reused in another wallet, in another contract, or after a
///      rotation, and nobody can take an identifier another signer is about
///      to use. HTS tokens with custom fees are refused: Hedera would charge
///      the fees to this contract, out of every wallet's money.
contract ColdGuardedVault {
    bytes32 public constant DOMAIN = keccak256("cold-quantum/guarded-vault/v1");
    bytes public constant MLDSA_CONTEXT = "cold-quantum/guarded-vault/v1";
    uint256 public constant KEY0_LENGTH = 24352;
    uint256 public constant KEY1_LENGTH = 22816;

    uint64 public constant MAX_DELAY = 30 days;
    uint64 public constant MAX_ESCAPE_DELAY = 365 days;
    /// @notice With a guardian, requests wait at least this long, so the
    ///         guardian has time to see them.
    uint64 public constant MIN_GUARDED_DELAY = 1 hours;
    /// @notice With a guardian, escape requests wait at least this long, so
    ///         owner and guardian have time to rotate keys away from a thief.
    uint64 public constant MIN_ESCAPE_DELAY = 7 days;
    /// @notice A request can be released for this long once its wait is
    ///         over; after that it is dead, so a forgotten request cannot
    ///         run years later.
    uint64 public constant RELEASE_WINDOW = 30 days;
    /// Gas every call out leaves behind, so the step can always finish and
    /// report what happened.
    uint256 internal constant GAS_RESERVE = 100_000;

    uint8 internal constant ACT_SEND = 1; // a: address, b: tinybars
    uint8 internal constant ACT_TRANSFER = 2; // a: wallet ID in this vault, b: tinybars
    uint8 internal constant ACT_ROTATE_LMS = 3; // a: LMS identifier, b: LMS root
    uint8 internal constant ACT_ROTATE_KEYS = 4; // a: key0, b: key1, c: LMS identifier, d: LMS root
    uint8 internal constant ACT_SET_GUARDIAN = 5; // a: key0, b: key1, c: LMS identifier, d: LMS root; all zero: none
    uint8 internal constant ACT_SET_DELAYS = 6; // a: delay, b: escape delay, in seconds
    uint8 internal constant ACT_SET_GAS_ALLOWANCE = 7; // a: tinybars a day
    uint8 internal constant ACT_SEND_TOKEN = 8; // a: token, b: address, c: amount
    uint8 internal constant ACT_TRANSFER_TOKEN = 9; // a: token, b: wallet ID in this vault, c: amount

    /// @notice One-time LMS keys per tree; how many the owner may use alone
    ///         while there is a guardian (the rest are kept for owner and
    ///         guardian together); and how many the guardian may use for
    ///         cancels and co-signatures (the last two are kept for its own
    ///         LMS rotation).
    uint64 public constant LMS_LEAVES = 1024;
    uint64 public constant OWNER_LEAVES = 1016;
    uint64 public constant GUARDIAN_LEAVES = 1022;

    /// Roles in an LMS identifier.
    uint8 internal constant OWNER_ROLE = 1;
    uint8 internal constant GUARDIAN_ROLE = 2;

    /// What a signature is for (the `kind` in its digest).
    bytes32 internal constant REQUEST = keccak256("cold-quantum/guarded-vault/request");
    bytes32 internal constant ESCAPE = keccak256("cold-quantum/guarded-vault/escape");
    bytes32 internal constant CANCEL = keccak256("cold-quantum/guarded-vault/cancel");
    bytes32 internal constant TOGETHER = keccak256("cold-quantum/guarded-vault/together");
    bytes32 internal constant GUARDIAN_TOGETHER = keccak256("cold-quantum/guarded-vault/guardian-together");
    bytes32 internal constant GUARDIAN_CANCEL = keccak256("cold-quantum/guarded-vault/guardian-cancel");
    bytes32 internal constant GUARDIAN_LMS = keccak256("cold-quantum/guarded-vault/guardian-lms");

    /// Hedera's token service system contract: associations and custom fees.
    address internal constant HTS = address(0x167);
    int256 internal constant SUCCESS = 22;

    IMLDSA87Verifier public immutable mldsa;

    /// @notice A key set: an expanded ML-DSA-87 key in two SSTORE2 halves and
    ///         the current LMS tree, with the signer's nonce.
    struct Keys {
        address key0;
        uint64 nonce; // signatures so far; never goes back
        address key1;
        uint64 lmsBase; // nonce at which the current LMS tree started
        bytes16 lmsId;
        uint32 tree; // number of the current LMS tree, part of its identifier
        bytes32 lmsRoot;
    }

    /// @notice Public keys as registered or rotated to.
    struct KeySpec {
        address key0;
        address key1;
        bytes16 lmsId;
        bytes32 lmsRoot;
    }

    struct Wallet {
        Keys owner;
        Keys guardian; // key0 == 0: no guardian
        bytes32 context; // fixed at registration; names the wallet's LMS trees
        uint64 delay;
        uint64 escapeDelay;
        uint64 epoch; // moves on with every rotation of the owner's keys
        uint64 gasDay; // the day (Unix time / 1 day) gasSpent counts
        uint32 guardianGen; // moves on with every new guardian
        uint256 gasAllowance; // tinybars a day the owner alone may refill, net
        uint256 gasSpent; // tinybars refilled on gasDay, net of HBAR attached
        uint256 balance; // tinybars
    }

    /// @notice What a request does. `act` is one of the ACT_ codes.
    struct Action {
        uint8 act;
        bytes32 a;
        bytes32 b;
        bytes32 c;
        bytes32 d;
    }

    /// @notice The owner's next one-time gas key and the tinybars it gets
    ///         (both signed), as in the Cold Quantum vault.
    struct Gas {
        address payable next;
        uint256 refill;
    }

    struct Ticket {
        bytes32 action; // keccak256(abi.encode(Action))
        uint64 readyAt;
        uint64 epoch;
        bool escape;
    }

    mapping(bytes32 => Wallet) internal wallets;
    /// @notice Pending requests by wallet and ticket (the owner's nonce when
    ///         it signed the request).
    mapping(bytes32 => mapping(uint64 => Ticket)) public tickets;
    /// @notice Token balances by wallet and token.
    mapping(bytes32 => mapping(address => uint256)) public tokenBalance;

    bool private transient locked;

    event KeyStored(address pointer, bytes32 codeHash);
    event Registered(
        bytes32 indexed wallet, KeySpec owner, KeySpec guardian, uint64 delay, uint64 escapeDelay, uint256 gasAllowance
    );
    event Deposited(bytes32 indexed wallet, address indexed from, uint256 amount);
    event TokenDeposited(bytes32 indexed wallet, address indexed token, address indexed from, uint256 amount);
    event Requested(bytes32 indexed wallet, uint64 indexed ticket, Action action, bool escape, uint64 readyAt);
    event Cancelled(bytes32 indexed wallet, uint64 indexed ticket, bool byGuardian);
    event Released(bytes32 indexed wallet, uint64 indexed ticket);
    event Sent(bytes32 indexed wallet, address indexed to, uint256 amount);
    event Transferred(bytes32 indexed wallet, bytes32 indexed to, uint256 amount);
    event TokenSent(bytes32 indexed wallet, address indexed token, address indexed to, uint256 amount);
    event TokenTransferred(bytes32 indexed wallet, address indexed token, bytes32 indexed to, uint256 amount);
    event LmsRotated(bytes32 indexed wallet, bool guardian, bytes16 lmsId, bytes32 lmsRoot);
    event KeysRotated(bytes32 indexed wallet, KeySpec owner, uint64 epoch);
    event GuardianSet(bytes32 indexed wallet, KeySpec guardian);
    event DelaysSet(bytes32 indexed wallet, uint64 delay, uint64 escapeDelay);
    event GasAllowanceSet(bytes32 indexed wallet, uint256 tinybarsPerDay);
    event GasRefilled(bytes32 indexed wallet, address indexed gas, uint256 amount);
    /// @notice A signer spent its own fast-lane signature alone (`abandon`).
    event Abandoned(bytes32 indexed wallet, bool byGuardian, uint64 nonce);
    /// @notice A signed step that could not be carried out. Its one-time
    ///         keys are spent all the same.
    event Failed(bytes32 indexed wallet, bytes32 reason);

    error UnknownWallet();
    error BadKey();
    error BadDelays();
    error BadSignature();
    error RefillFailed();
    error WrongOneTimeKey(uint64 expected, uint64 got);
    error OneTimeKeysUsedUp();
    error NoGuardian();
    error NoSuchRequest();
    error NotReady(uint64 readyAt);
    error Voided();
    error WrongAction();
    error ActionFailed(bytes32 reason);
    error Reentered();
    error TokenFailed();
    error LastKey();
    error Expired();
    error OnlySelf();

    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    constructor(IMLDSA87Verifier verifier) {
        mldsa = verifier;
    }

    // -- keys and registration -----------------------------------------------

    /// @notice Store one half of an expanded ML-DSA-87 key as an SSTORE2 data
    ///         contract. Anyone may; what counts is the content (its code hash).
    function storeKey(bytes calldata chunk) external returns (address pointer) {
        if (chunk.length != KEY0_LENGTH && chunk.length != KEY1_LENGTH) revert BadKey();
        pointer = SSTORE2.write(chunk);
        emit KeyStored(pointer, pointer.codehash);
    }

    /// @notice What a wallet's LMS identifiers are made from: this network
    ///         and contract, the code hashes of the owner's (and guardian's)
    ///         ML-DSA-87 key halves, the delays and the gas allowance.
    function walletContext(
        bytes32[2] memory ownerKey,
        bytes32[2] memory guardianKey,
        uint64 delay,
        uint64 escapeDelay,
        uint256 gasAllowance
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN, block.chainid, address(this), ownerKey, guardianKey, delay, escapeDelay, gasAllowance)
        );
    }

    /// @notice The identifier of LMS tree `tree` of a signer: the owner
    ///         (role 1, generation 0) or the guardian of generation `gen`
    ///         (role 2; each new guardian is the next generation).
    function lmsIdFor(bytes32 context, uint8 role, uint32 gen, uint32 tree) public pure returns (bytes16) {
        return bytes16(keccak256(abi.encode(context, role, gen, tree)));
    }

    /// @notice The ID of a wallet: its context and its first LMS roots, so it
    ///         commits to everything the wallet starts with. Anyone can
    ///         register anyone's wallet, but never with other keys, another
    ///         guardian, other delays or another gas allowance under the same
    ///         ID.
    function walletId(bytes32 context, bytes32 ownerLmsRoot, bytes32 guardianLmsRoot) public pure returns (bytes32) {
        return keccak256(abi.encode(context, ownerLmsRoot, guardianLmsRoot));
    }

    /// @notice Register a wallet. The HBAR attached goes into it, less
    ///         `gas.refill` for the owner's first one-time gas key.
    ///         `gasAllowance` caps what the owner alone may refill a day. The
    ///         LMS identifiers must be the wallet's first ones (`lmsIdFor`
    ///         with tree 0; generation 1 for the guardian).
    function register(
        KeySpec calldata ownerKeys,
        KeySpec calldata guardianKeys,
        uint64 delay,
        uint64 escapeDelay,
        uint256 gasAllowance,
        Gas calldata gas
    ) external payable nonReentrant returns (bytes32 id) {
        if (!_validKeys(ownerKeys.key0, ownerKeys.key1) || gas.refill > msg.value) revert BadKey();
        bool guarded = guardianKeys.key0 != address(0);
        if (guarded) {
            if (!_validKeys(guardianKeys.key0, guardianKeys.key1)) revert BadKey();
        } else if (guardianKeys.key1 != address(0) || guardianKeys.lmsId != 0 || guardianKeys.lmsRoot != 0) {
            revert BadKey();
        }
        if (!_delaysOk(guarded, delay, escapeDelay)) revert BadDelays();

        bytes32[2] memory none;
        bytes32 context = walletContext(
            [ownerKeys.key0.codehash, ownerKeys.key1.codehash],
            guarded ? [guardianKeys.key0.codehash, guardianKeys.key1.codehash] : none,
            delay,
            escapeDelay,
            gasAllowance
        );
        if (ownerKeys.lmsId != lmsIdFor(context, OWNER_ROLE, 0, 0)) revert BadKey();
        if (guarded && guardianKeys.lmsId != lmsIdFor(context, GUARDIAN_ROLE, 1, 0)) revert BadKey();
        id = walletId(context, ownerKeys.lmsRoot, guardianKeys.lmsRoot);
        Wallet storage w = wallets[id];
        // The ID commits to everything, so registering it again is the same
        // wallet: a copy sent first by someone else only means this call
        // deposits and pays the gas key.
        if (w.owner.key0 == address(0)) {
            w.owner = Keys(ownerKeys.key0, 0, ownerKeys.key1, 0, ownerKeys.lmsId, 0, ownerKeys.lmsRoot);
            if (guarded) {
                w.guardian =
                    Keys(guardianKeys.key0, 0, guardianKeys.key1, 0, guardianKeys.lmsId, 0, guardianKeys.lmsRoot);
                w.guardianGen = 1;
            }
            w.context = context;
            w.delay = delay;
            w.escapeDelay = escapeDelay;
            w.gasAllowance = gasAllowance;
            emit Registered(id, ownerKeys, guardianKeys, delay, escapeDelay, gasAllowance);
        }
        // += : transfers may have reached the ID before it was registered
        w.balance += msg.value - gas.refill;
        if (msg.value > gas.refill) emit Deposited(id, msg.sender, msg.value - gas.refill);
        if (gas.refill > 0) {
            (bool ok,,) = _call(gas.next, gas.refill, "");
            if (!ok) revert RefillFailed();
            emit GasRefilled(id, gas.next, gas.refill);
        }
    }

    /// @notice Add HBAR to a wallet. Anyone may pay in.
    function deposit(bytes32 id) external payable {
        Wallet storage w = _wallet(id);
        w.balance += msg.value;
        emit Deposited(id, msg.sender, msg.value);
    }

    /// @notice Add `amount` of `token` to a wallet, taken from the caller
    ///         (who has approved this vault). The wallet is credited with what
    ///         actually arrived.
    function depositToken(bytes32 id, address token, uint256 amount) external nonReentrant {
        _wallet(id);
        if (_htsFees(token)) revert TokenFailed();
        uint256 hbar = address(this).balance;
        uint256 before = _balanceOf(token);
        (bool ok, uint256 word, uint256 size) =
            _call(token, 0, abi.encodeCall(IERC20Min.transferFrom, (msg.sender, address(this), amount)));
        if (!_tokenOk(ok, word, size) || address(this).balance != hbar) revert TokenFailed();
        uint256 received = _balanceOf(token) - before;
        tokenBalance[id][token] += received;
        emit TokenDeposited(id, token, msg.sender, received);
    }

    /// @notice On Hedera, associate this vault with an HTS token so that it
    ///         can hold it. Anyone may call, and pays for it.
    function associate(address token) external {
        (bool ok, bytes memory ret) =
            HTS.call(abi.encodeWithSignature("associateToken(address,address)", address(this), token));
        // 22: SUCCESS, 194: TOKEN_ALREADY_ASSOCIATED_TO_ACCOUNT
        int256 code = ok && ret.length >= 32 ? abi.decode(ret, (int256)) : int256(-1);
        if (code != 22 && code != 194) revert TokenFailed();
    }

    // -- what gets signed -----------------------------------------------------

    function actionHash(Action calldata x) public pure returns (bytes32) {
        return keccak256(abi.encode(x.act, x.a, x.b, x.c, x.d));
    }

    /// @notice The digest a signature signs. It binds the network, this
    ///         contract, the wallet, what the signature is for (`kind`,
    ///         `body`), the owner's next gas key and its refill, and the
    ///         signer's nonce, so a signature works once, for one thing, in
    ///         one place. Guardian cancels and rotations carry no gas key
    ///         (zeros).
    function digest(bytes32 id, bytes32 kind, bytes32 body, address next, uint256 refill, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), id, kind, body, next, refill, nonce));
    }

    // -- the owner ------------------------------------------------------------

    /// @notice The owner asks for `x`. It waits `delay` (`escapeDelay` for an
    ///         escape) and is then released by anyone with `release`; with no
    ///         wait it runs at once. HBAR attached goes into the wallet first;
    ///         `gas.refill` goes to the owner's next gas key last.
    function request(
        bytes32 id,
        Action calldata x,
        bool escape,
        Gas calldata gas,
        bytes calldata mldsaSig,
        bytes calldata lmsSig
    ) external payable nonReentrant {
        Wallet storage w = _wallet(id);
        // The last one-time key the owner may use alone only asks for the
        // owner's next tree, so the owner alone can always get to a fresh one;
        // with a guardian, as an escape it cannot cancel.
        if (
            w.owner.nonce - w.owner.lmsBase + 1 == _ownerLeaves(w)
                && !(_nextRotation(w, x) && (escape || w.guardian.key0 == address(0)))
        ) revert LastKey();
        _attach(w, id);
        uint64 ticket = w.owner.nonce;
        bytes32 action = actionHash(x);
        _authorize(
            w.owner,
            digest(id, escape ? ESCAPE : REQUEST, action, gas.next, gas.refill, ticket),
            mldsaSig,
            lmsSig,
            _ownerLeaves(w)
        );
        uint64 wait = escape ? w.escapeDelay : w.delay;
        if (wait == 0) {
            (bool ok, bytes32 reason) = _execute(w, id, x);
            if (!ok) emit Failed(id, reason);
        } else {
            uint64 readyAt = uint64(block.timestamp) + wait;
            tickets[id][ticket] = Ticket(action, readyAt, w.epoch, escape);
            emit Requested(id, ticket, x, escape, readyAt);
        }
        _refill(w, id, gas, true);
    }

    /// @notice The owner withdraws a pending request, escapes included.
    function cancel(bytes32 id, uint64 ticket, Gas calldata gas, bytes calldata mldsaSig, bytes calldata lmsSig)
        external
        payable
        nonReentrant
    {
        Wallet storage w = _wallet(id);
        if (w.owner.nonce - w.owner.lmsBase + 1 == _ownerLeaves(w)) revert LastKey();
        _attach(w, id);
        _authorize(
            w.owner,
            digest(id, CANCEL, bytes32(uint256(ticket)), gas.next, gas.refill, w.owner.nonce),
            mldsaSig,
            lmsSig,
            _ownerLeaves(w)
        );
        if (tickets[id][ticket].readyAt == 0) {
            emit Failed(id, "no request");
        } else {
            delete tickets[id][ticket];
            emit Cancelled(id, ticket, false);
        }
        _refill(w, id, gas, true);
    }

    /// @notice Owner and guardian sign `x` together: it runs at once. Each
    ///         signs its own digest (the action, the gas key and its own
    ///         nonce), so one signer's nonce moving on never makes the other
    ///         sign again.
    function together(
        bytes32 id,
        Action calldata x,
        Gas calldata gas,
        bytes calldata ownerMldsa,
        bytes calldata ownerLms,
        bytes calldata guardianMldsa,
        bytes calldata guardianLms
    ) external payable nonReentrant {
        Wallet storage w = _wallet(id);
        if (w.guardian.key0 == address(0)) revert NoGuardian();
        // The owner's last key alone and the last key of its tree only move
        // it to its next tree.
        uint64 leaf = w.owner.nonce - w.owner.lmsBase + 1;
        if ((leaf == OWNER_LEAVES || leaf == LMS_LEAVES) && !_nextRotation(w, x)) revert LastKey();
        _attach(w, id);
        bytes32 action = actionHash(x);
        // Both one-time keys are checked before either signature.
        _checkLeaf(w.owner, ownerLms, LMS_LEAVES);
        _checkLeaf(w.guardian, guardianLms, GUARDIAN_LEAVES);
        _verify(w.owner, digest(id, TOGETHER, action, gas.next, gas.refill, w.owner.nonce), ownerMldsa, ownerLms);
        _verify(
            w.guardian,
            digest(id, GUARDIAN_TOGETHER, action, gas.next, gas.refill, w.guardian.nonce),
            guardianMldsa,
            guardianLms
        );
        (bool ok, bytes32 reason) = _execute(w, id, x);
        if (!ok) emit Failed(id, reason);
        _refill(w, id, gas, false);
    }

    /// @notice A signer gives up a fast-lane signature that never landed: the
    ///         same signature, submitted alone, spends its one-time key and
    ///         moves only that signer's nonce on. Nothing else happens. Without
    ///         this, a co-signer who never submits would hold the other's next
    ///         key forever, since a client never signs a second message with it.
    ///         The owner may not use a key here that it may not use alone.
    function abandon(
        bytes32 id,
        bool byGuardian,
        Action calldata x,
        Gas calldata gas,
        bytes calldata mldsaSig,
        bytes calldata lmsSig
    ) external nonReentrant {
        Wallet storage w = _wallet(id);
        bytes32 action = actionHash(x);
        uint64 nonce;
        if (byGuardian) {
            if (w.guardian.key0 == address(0)) revert NoGuardian();
            nonce = w.guardian.nonce;
            _authorize(
                w.guardian,
                digest(id, GUARDIAN_TOGETHER, action, gas.next, gas.refill, nonce),
                mldsaSig,
                lmsSig,
                GUARDIAN_LEAVES
            );
        } else {
            if (w.owner.nonce - w.owner.lmsBase + 1 >= _ownerLeaves(w)) revert LastKey();
            nonce = w.owner.nonce;
            _authorize(w.owner, digest(id, TOGETHER, action, gas.next, gas.refill, nonce), mldsaSig, lmsSig, _ownerLeaves(w));
        }
        emit Abandoned(id, byGuardian, nonce);
    }

    /// @notice Anyone runs a request whose wait is over, within
    ///         `RELEASE_WINDOW`. Reverts, and keeps the request, if it cannot
    ///         run now (for example for lack of balance), so it can be
    ///         released again later.
    function release(bytes32 id, uint64 ticket, Action calldata x) external nonReentrant {
        Wallet storage w = _wallet(id);
        Ticket memory t = tickets[id][ticket];
        if (t.readyAt == 0) revert NoSuchRequest();
        if (t.epoch != w.epoch) revert Voided();
        if (block.timestamp < t.readyAt) revert NotReady(t.readyAt);
        if (block.timestamp > t.readyAt + RELEASE_WINDOW) revert Expired();
        if (t.action != actionHash(x)) revert WrongAction();
        delete tickets[id][ticket];
        (bool ok, bytes32 reason) = _execute(w, id, x);
        if (!ok) revert ActionFailed(reason);
        emit Released(id, ticket);
    }

    // -- the guardian ---------------------------------------------------------

    /// @notice The guardian cancels a pending request; not an escape.
    function guardianCancel(bytes32 id, uint64 ticket, bytes calldata mldsaSig, bytes calldata lmsSig)
        external
        nonReentrant
    {
        Wallet storage w = _wallet(id);
        if (w.guardian.key0 == address(0)) revert NoGuardian();
        _authorize(
            w.guardian,
            digest(id, GUARDIAN_CANCEL, bytes32(uint256(ticket)), address(0), 0, w.guardian.nonce),
            mldsaSig,
            lmsSig,
            GUARDIAN_LEAVES
        );
        Ticket storage t = tickets[id][ticket];
        if (t.readyAt == 0) return _fail(id, "no request");
        if (t.escape) return _fail(id, "escape");
        delete tickets[id][ticket];
        emit Cancelled(id, ticket, true);
    }

    /// @notice The guardian moves to its next LMS tree (identifier from
    ///         `nextLmsIds`). It may use its last two one-time keys for this.
    function guardianRotateLms(bytes32 id, bytes16 lmsId, bytes32 lmsRoot, bytes calldata mldsaSig, bytes calldata lmsSig)
        external
        nonReentrant
    {
        Wallet storage w = _wallet(id);
        if (w.guardian.key0 == address(0)) revert NoGuardian();
        uint32 next = w.guardian.tree + 1;
        if (lmsId != lmsIdFor(w.context, GUARDIAN_ROLE, w.guardianGen, next)) revert BadKey();
        bytes32 body = keccak256(abi.encode(lmsId, lmsRoot));
        _authorize(w.guardian, digest(id, GUARDIAN_LMS, body, address(0), 0, w.guardian.nonce), mldsaSig, lmsSig, LMS_LEAVES);
        w.guardian.lmsId = lmsId;
        w.guardian.lmsRoot = lmsRoot;
        w.guardian.lmsBase = w.guardian.nonce;
        w.guardian.tree = next;
        emit LmsRotated(id, true, lmsId, lmsRoot);
    }

    // -- views ----------------------------------------------------------------

    function owner(bytes32 id) external view returns (Keys memory) {
        return wallets[id].owner;
    }

    function guardian(bytes32 id) external view returns (Keys memory) {
        return wallets[id].guardian;
    }

    /// @notice A wallet's delays, key epoch, daily gas allowance and what is
    ///         left of it today, and balance (tinybars).
    function config(bytes32 id)
        external
        view
        returns (uint64 delay, uint64 escapeDelay, uint64 epoch, uint256 gasAllowance, uint256 gasLeft, uint256 balance)
    {
        Wallet storage w = wallets[id];
        uint256 spent = w.gasDay == block.timestamp / 1 days ? w.gasSpent : 0;
        gasLeft = spent < w.gasAllowance ? w.gasAllowance - spent : 0;
        return (w.delay, w.escapeDelay, w.epoch, w.gasAllowance, gasLeft, w.balance);
    }

    /// @notice The identifiers the next LMS trees must have: the owner's next
    ///         tree, the current guardian's next tree, and a new guardian's
    ///         first tree.
    function nextLmsIds(bytes32 id) external view returns (bytes16 ownerNext, bytes16 guardianNext, bytes16 newGuardian) {
        Wallet storage w = _wallet(id);
        ownerNext = lmsIdFor(w.context, OWNER_ROLE, 0, w.owner.tree + 1);
        guardianNext = lmsIdFor(w.context, GUARDIAN_ROLE, w.guardianGen, w.guardian.tree + 1);
        newGuardian = lmsIdFor(w.context, GUARDIAN_ROLE, w.guardianGen + 1, 0);
    }

    // -- internals ------------------------------------------------------------

    function _wallet(bytes32 id) private view returns (Wallet storage w) {
        w = wallets[id];
        if (w.owner.key0 == address(0)) revert UnknownWallet();
    }

    function _validKeys(address key0, address key1) private view returns (bool) {
        return key0.code.length == KEY0_LENGTH + 1 && key1.code.length == KEY1_LENGTH + 1;
    }

    function _delaysOk(bool guarded, uint64 delay, uint64 escapeDelay) private pure returns (bool) {
        if (delay > MAX_DELAY || escapeDelay > MAX_ESCAPE_DELAY || escapeDelay < delay) return false;
        return !guarded || (delay >= MIN_GUARDED_DELAY && escapeDelay >= MIN_ESCAPE_DELAY);
    }

    /// @dev With a guardian the owner alone may not use the last keys of its
    ///      tree; without one there is nobody to keep them for.
    function _ownerLeaves(Wallet storage w) private view returns (uint64) {
        return w.guardian.key0 == address(0) ? LMS_LEAVES : OWNER_LEAVES;
    }

    function _attach(Wallet storage w, bytes32 id) private {
        if (msg.value > 0) {
            w.balance += msg.value;
            emit Deposited(id, msg.sender, msg.value);
        }
    }

    /// @dev Pay the owner's next gas key, always the last step of a call.
    ///      Signed by the owner alone (`limited`), the refill counts against
    ///      the day's allowance, less the HBAR attached to the same call: a
    ///      thief holding the words can take at most the allowance a day this
    ///      way. Nothing is counted unless the payment goes through.
    function _refill(Wallet storage w, bytes32 id, Gas calldata gas, bool limited) private {
        if (gas.refill == 0) return;
        uint256 net;
        if (limited) {
            uint64 day = uint64(block.timestamp / 1 days);
            if (w.gasDay != day) {
                w.gasDay = day;
                w.gasSpent = 0;
            }
            net = gas.refill > msg.value ? gas.refill - msg.value : 0;
            // Written so it cannot overflow: nothing may revert after a
            // signature checked out, whatever refill was signed.
            if (net > w.gasAllowance || w.gasSpent > w.gasAllowance - net) return _fail(id, "gas allowance");
        }
        if (w.balance < gas.refill) return _fail(id, "refill");
        w.balance -= gas.refill;
        w.gasSpent += net;
        (bool ok,,) = _call(gas.next, gas.refill, "");
        if (!ok) {
            w.balance += gas.refill;
            w.gasSpent -= net;
            return _fail(id, "refill");
        }
        emit GasRefilled(id, gas.next, gas.refill);
    }

    /// @dev Carry out `x`. Never reverts: the caller decides what a failure means.
    function _execute(Wallet storage w, bytes32 id, Action calldata x) private returns (bool, bytes32) {
        uint8 act = x.act;
        if (act == ACT_SEND) {
            uint256 amount = uint256(x.b);
            address payable to = payable(address(uint160(uint256(x.a))));
            if (uint256(x.a) >> 160 != 0 || w.balance < amount) return (false, "balance");
            w.balance -= amount;
            (bool sent,,) = _call(to, amount, "");
            if (!sent) {
                w.balance += amount;
                return (false, "transfer");
            }
            emit Sent(id, to, amount);
        } else if (act == ACT_TRANSFER) {
            uint256 amount = uint256(x.b);
            if (x.a == id || w.balance < amount) return (false, "balance");
            w.balance -= amount;
            wallets[x.a].balance += amount;
            emit Transferred(id, x.a, amount);
        } else if (act == ACT_SEND_TOKEN || act == ACT_TRANSFER_TOKEN) {
            return _executeToken(id, x);
        } else if (act == ACT_ROTATE_LMS) {
            bytes16 lmsId = bytes16(x.a);
            uint32 next = w.owner.tree + 1;
            if (lmsId != lmsIdFor(w.context, OWNER_ROLE, 0, next)) return (false, "lms id");
            w.owner.lmsId = lmsId;
            w.owner.lmsRoot = x.b;
            w.owner.lmsBase = w.owner.nonce;
            w.owner.tree = next;
            emit LmsRotated(id, false, lmsId, x.b);
        } else if (act == ACT_ROTATE_KEYS) {
            KeySpec memory k = _keySpec(x);
            uint32 next = w.owner.tree + 1;
            if (!_validKeys(k.key0, k.key1) || k.lmsId != lmsIdFor(w.context, OWNER_ROLE, 0, next)) {
                return (false, "keys");
            }
            w.owner.key0 = k.key0;
            w.owner.key1 = k.key1;
            w.owner.lmsId = k.lmsId;
            w.owner.lmsRoot = k.lmsRoot;
            w.owner.lmsBase = w.owner.nonce;
            w.owner.tree = next;
            w.epoch += 1;
            emit KeysRotated(id, k, w.epoch);
        } else if (act == ACT_SET_GUARDIAN) {
            KeySpec memory k = _keySpec(x);
            if (k.key0 == address(0) && k.key1 == address(0) && k.lmsId == 0 && k.lmsRoot == 0) {
                delete w.guardian;
            } else {
                uint32 gen = w.guardianGen + 1;
                if (!_validKeys(k.key0, k.key1) || !_delaysOk(true, w.delay, w.escapeDelay)) return (false, "guardian");
                if (k.lmsId != lmsIdFor(w.context, GUARDIAN_ROLE, gen, 0)) return (false, "lms id");
                w.guardian = Keys(k.key0, 0, k.key1, 0, k.lmsId, 0, k.lmsRoot);
                w.guardianGen = gen;
            }
            emit GuardianSet(id, k);
        } else if (act == ACT_SET_DELAYS) {
            if (uint256(x.a) > type(uint64).max || uint256(x.b) > type(uint64).max) return (false, "delays");
            uint64 delay = uint64(uint256(x.a));
            uint64 escapeDelay = uint64(uint256(x.b));
            if (!_delaysOk(w.guardian.key0 != address(0), delay, escapeDelay)) return (false, "delays");
            w.delay = delay;
            w.escapeDelay = escapeDelay;
            emit DelaysSet(id, delay, escapeDelay);
        } else if (act == ACT_SET_GAS_ALLOWANCE) {
            w.gasAllowance = uint256(x.a);
            emit GasAllowanceSet(id, uint256(x.a));
        } else {
            return (false, "act");
        }
        return (true, 0);
    }

    /// @dev Send a token to an address, or move it to another wallet here.
    function _executeToken(bytes32 id, Action calldata x) private returns (bool, bytes32) {
        address token = address(uint160(uint256(x.a)));
        uint256 amount = uint256(x.c);
        mapping(address => uint256) storage bal = tokenBalance[id];
        if (uint256(x.a) >> 160 != 0 || bal[token] < amount) return (false, "token balance");
        if (x.act == ACT_TRANSFER_TOKEN) {
            mapping(address => uint256) storage dest = tokenBalance[x.b];
            if (x.b == id || dest[token] > type(uint256).max - amount) return (false, "token balance");
            bal[token] -= amount;
            dest[token] += amount;
            emit TokenTransferred(id, token, x.b, amount);
            return (true, 0);
        }
        if (uint256(x.b) >> 160 != 0) return (false, "token transfer");
        address to = address(uint160(uint256(x.b)));
        bal[token] -= amount;
        (bool ok,,) = _call(address(this), 0, abi.encodeCall(this.tokenOut, (token, to, amount)));
        if (!ok) {
            bal[token] += amount;
            return (false, "token transfer");
        }
        emit TokenSent(id, token, to, amount);
        return (true, 0);
    }

    /// @dev A token transfer out, called by this contract on itself so that
    ///      it can be undone whole: refused for an HTS token with custom fees,
    ///      and undone unless exactly `amount` left this contract and none of
    ///      its HBAR did.
    function tokenOut(address token, address to, uint256 amount) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (_htsFees(token)) revert TokenFailed();
        uint256 hbar = address(this).balance;
        uint256 before = _balanceOf(token);
        (bool ok, uint256 word, uint256 size) = _call(token, 0, abi.encodeCall(IERC20Min.transfer, (to, amount)));
        if (!_tokenOk(ok, word, size) || address(this).balance != hbar || before - _balanceOf(token) != amount) {
            revert TokenFailed();
        }
    }

    function _keySpec(Action calldata x) private pure returns (KeySpec memory) {
        return KeySpec(address(uint160(uint256(x.a))), address(uint160(uint256(x.b))), bytes16(x.c), x.d);
    }

    /// @dev Whether `x` moves the owner to its next LMS tree, as things stand.
    function _nextRotation(Wallet storage w, Action calldata x) private view returns (bool) {
        bytes16 next = lmsIdFor(w.context, OWNER_ROLE, 0, w.owner.tree + 1);
        if (x.act == ACT_ROTATE_LMS) return bytes16(x.a) == next;
        if (x.act != ACT_ROTATE_KEYS) return false;
        KeySpec memory k = _keySpec(x);
        return k.lmsId == next && _validKeys(k.key0, k.key1);
    }

    /// @dev Call out, keeping `GAS_RESERVE` for the rest of the step and
    ///      copying at most one word of what comes back: a callee that burns
    ///      its gas or returns a flood of data only fails its own call.
    function _call(address to, uint256 value, bytes memory data) private returns (bool ok, uint256 word, uint256 size) {
        uint256 g = gasleft();
        if (g <= GAS_RESERVE) return (false, 0, 0);
        g -= GAS_RESERVE;
        assembly ("memory-safe") {
            ok := call(g, to, value, add(data, 32), mload(data), 0, 0)
            size := returndatasize()
            if gt(size, 31) {
                returndatacopy(0, 0, 32)
                word := mload(0)
            }
        }
    }

    /// @dev A token call answered with nothing or with true.
    function _tokenOk(bool ok, uint256 word, uint256 size) private pure returns (bool) {
        return ok && (size == 0 || (size >= 32 && word == 1));
    }

    function _balanceOf(address token) private view returns (uint256 amount) {
        bytes memory data = abi.encodeCall(IERC20Min.balanceOf, (address(this)));
        bool ok;
        uint256 size;
        assembly ("memory-safe") {
            ok := staticcall(gas(), token, add(data, 32), mload(data), 0, 0)
            size := returndatasize()
            if gt(size, 31) {
                returndatacopy(0, 0, 32)
                amount := mload(0)
            }
        }
        if (!ok || size < 32) revert TokenFailed();
    }

    /// @dev Whether `token` is an HTS token with custom fees: fixed fees
    ///      would be charged to this contract in HBAR or another token, out
    ///      of every wallet's money, so such tokens are refused. No answer
    ///      from 0x167 at all means this is not Hedera; an answer that is not
    ///      SUCCESS means `token` is not an HTS token; anything unreadable is
    ///      refused.
    function _htsFees(address token) private returns (bool) {
        (bool ok, bytes memory ret) = HTS.call(abi.encodeWithSignature("getTokenCustomFees(address)", token));
        if (!ok) return true;
        if (ret.length == 0) return false;
        if (ret.length < 32) return true;
        if (abi.decode(ret, (int256)) != SUCCESS) return false;
        if (ret.length < 128) return true;
        for (uint256 i = 1; i < 4; i++) {
            uint256 offset;
            uint256 count;
            assembly ("memory-safe") {
                offset := mload(add(ret, add(32, mul(i, 32))))
            }
            if (offset > ret.length - 32) return true;
            assembly ("memory-safe") {
                count := mload(add(add(ret, 32), offset))
            }
            if (count != 0) return true;
        }
        return false;
    }

    function _fail(bytes32 id, bytes32 reason) private {
        emit Failed(id, reason);
    }

    /// @dev Both signatures of one signer over the digest, with that signer's
    ///      next one-time LMS key, which must be below `leaves`; moves the
    ///      signer's nonce on.
    function _authorize(Keys storage k, bytes32 d, bytes calldata mldsaSig, bytes calldata lmsSig, uint64 leaves)
        private
    {
        _checkLeaf(k, lmsSig, leaves);
        _verify(k, d, mldsaSig, lmsSig);
    }

    function _checkLeaf(Keys storage k, bytes calldata lmsSig, uint64 leaves) private view {
        uint64 leaf = k.nonce - k.lmsBase;
        if (leaf >= leaves) revert OneTimeKeysUsedUp();
        uint32 q = LMS.leafOf(lmsSig);
        if (q != leaf) revert WrongOneTimeKey(leaf, q);
    }

    function _verify(Keys storage k, bytes32 d, bytes calldata mldsaSig, bytes calldata lmsSig) private {
        bytes memory m = abi.encodePacked(d);
        if (!LMS.verify(k.lmsId, k.lmsRoot, m, lmsSig)) revert BadSignature();
        if (!mldsa.verify(k.key0, k.key1, m, mldsaSig, MLDSA_CONTEXT)) revert BadSignature();
        k.nonce += 1;
    }
}
