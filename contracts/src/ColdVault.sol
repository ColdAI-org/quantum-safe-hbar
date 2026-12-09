// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

import {LMS} from "./LMS.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";

/// @notice The ML-DSA-87 verifier (FIPS 204, category 5): ColdMLDSA87.sol.
interface IMLDSA87 {
    function verify(address key0, address key1, bytes calldata m, bytes calldata sig, bytes calldata ctx)
        external
        view
        returns (bool);
}

/// @title Cold Quantum post-quantum vault (v2)
/// @notice Holds HBAR for Cold Quantum wallets. Money only moves with two
///         post-quantum signatures from unrelated families of mathematics:
///         ML-DSA-87 (lattices, FIPS 204, NIST category 5) and LMS (hash-based,
///         RFC 8554). Anyone may submit a signed operation and pay its gas:
///         the signatures decide, not the sender.
/// @dev No owner, no admin key, no upgrade path. Amounts are in tinybars
///      (Hedera's EVM unit: 1 HBAR = 100,000,000 tinybars).
///
///      Classical keys only ever pay gas, one key per operation: every signed
///      operation names the next gas address and the HBAR to send it, both
///      covered by the signatures, and sweeps whatever its sender attaches
///      into the wallet. A gas key's public key appears on the ledger only
///      once it has done its single job, by which time it holds almost
///      nothing; the next one is known only by its address (a hash).
///
///      Message payments go to ColdAI's own vault wallet (`treasury`), so
///      ColdAI's earnings are protected by the same two signatures. The
///      treasury wallet also names the address for memo payments made from
///      any Hedera wallet (`paymentAddress`), so ColdAI can move that address
///      on before its key is ever used.
///
///      Once both signatures check out, the wallet's nonce moves on even if
///      the operation then fails (for example for lack of balance): LMS keys
///      are one-time keys, so a published signature must never be replaced by
///      a different one under the same key.
contract ColdVault {
    /// @notice One message costs 0.1 HBAR.
    uint256 public constant MESSAGE_PRICE = 10_000_000;
    bytes32 public constant DOMAIN = keccak256("cold-quantum/vault/v2");
    bytes public constant MLDSA_CONTEXT = "cold-quantum/vault/v2";
    /// @notice Sizes of the two halves of an expanded ML-DSA-87 key.
    uint256 public constant KEY0_LENGTH = 24352;
    uint256 public constant KEY1_LENGTH = 22816;

    uint8 public constant OP_SEND = 1;
    uint8 public constant OP_BUY_MESSAGES = 2;
    uint8 public constant OP_ROTATE_LMS = 3;
    uint8 public constant OP_TRANSFER = 4;
    uint8 public constant OP_SET_PAYMENT_ADDRESS = 5;

    IMLDSA87 public immutable mldsa;
    /// @notice ColdAI's vault wallet: message payments are credited to it.
    bytes32 public immutable treasury;
    /// @notice Where memo payments from any Hedera wallet go, as named by the
    ///         treasury wallet (zero until it names one).
    address public paymentAddress;

    /// @notice When each payment address was in use: from `since` until
    ///         `until` (0 while current). An address is never used twice, so
    ///         a key revealed by sweeping it cannot be used to fake payments.
    struct Window {
        uint64 since;
        uint64 until;
    }

    mapping(address => Window) public paymentWindows;

    struct Wallet {
        address key0; // SSTORE2 pointers to the expanded ML-DSA-87 key
        uint64 nonce; // operations so far; never goes back
        address key1;
        uint64 lmsBase; // nonce at which the current LMS tree started
        bytes16 lmsId; // LMS key identifier I
        bytes32 lmsRoot; // LMS public root T[1]
        uint256 balance; // tinybars
    }

    mapping(bytes32 => Wallet) public wallets;

    event KeyStored(address pointer, bytes32 codeHash);
    event Registered(bytes32 indexed wallet, address key0, address key1, bytes16 lmsId, bytes32 lmsRoot);
    event Deposited(bytes32 indexed wallet, address indexed from, uint256 amount);
    event Sent(bytes32 indexed wallet, address indexed to, uint256 amount, uint64 nonce);
    event Transferred(bytes32 indexed wallet, bytes32 indexed to, uint256 amount, uint64 nonce);
    event MessagesBought(bytes32 indexed wallet, uint256 messages, uint256 amount, uint64 nonce);
    event LmsRotated(bytes32 indexed wallet, bytes16 lmsId, bytes32 lmsRoot, uint64 nonce);
    event PaymentAddressSet(address indexed paymentAddress, uint64 nonce);
    event GasRefilled(bytes32 indexed wallet, address indexed gas, uint256 amount, uint64 nonce);
    /// @notice A signed operation that could not be carried out. Its one-time
    ///         key is spent all the same.
    event Failed(bytes32 indexed wallet, uint8 op, uint64 nonce, bytes32 reason);

    error AlreadyRegistered();
    error UnknownWallet();
    error BadKey();
    error BadSignature();
    error RefillFailed();
    error WrongOneTimeKey(uint64 expected, uint64 got);
    error OneTimeKeysUsedUp();

    constructor(IMLDSA87 verifier, bytes32 treasury_) {
        mldsa = verifier;
        treasury = treasury_;
    }

    /// @notice Store one half of an expanded ML-DSA-87 key as an SSTORE2 data
    ///         contract. Anyone may; what counts is the content (its code hash).
    function storeKey(bytes calldata chunk) external returns (address pointer) {
        if (chunk.length != KEY0_LENGTH && chunk.length != KEY1_LENGTH) revert BadKey();
        pointer = SSTORE2.write(chunk);
        emit KeyStored(pointer, pointer.codehash);
    }

    /// @notice The ID of a wallet: a commitment to both public keys (the code
    ///         hashes of the two key halves, `keccak256(0x00 ‖ data)`, and the
    ///         LMS key).
    function walletId(bytes32 key0Hash, bytes32 key1Hash, bytes16 lmsId, bytes32 lmsRoot) public pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, key0Hash, key1Hash, lmsId, lmsRoot));
    }

    /// @notice Register a wallet's public keys. Anyone may do it for anyone:
    ///         the ID commits to the keys, so nobody can register someone
    ///         else's ID with other keys, and a wallet can never be reset. The
    ///         HBAR attached goes into the wallet, less `refill` for its first
    ///         one-time gas key.
    function register(address key0, address key1, bytes16 lmsId, bytes32 lmsRoot, address payable nextGas, uint256 refill)
        external
        payable
        returns (bytes32 id)
    {
        if (key0.code.length != KEY0_LENGTH + 1 || key1.code.length != KEY1_LENGTH + 1 || refill > msg.value) {
            revert BadKey();
        }
        id = walletId(key0.codehash, key1.codehash, lmsId, lmsRoot);
        Wallet storage w = wallets[id];
        if (w.key0 != address(0)) revert AlreadyRegistered();
        w.key0 = key0;
        w.key1 = key1;
        w.lmsId = lmsId;
        w.lmsRoot = lmsRoot;
        // += : transfers may have reached the ID before it was registered
        w.balance += msg.value - refill;
        emit Registered(id, key0, key1, lmsId, lmsRoot);
        if (msg.value > refill) emit Deposited(id, msg.sender, msg.value - refill);
        if (refill > 0) {
            (bool ok,) = nextGas.call{value: refill}("");
            if (!ok) revert RefillFailed();
            emit GasRefilled(id, nextGas, refill, 0);
        }
    }

    /// @notice Add HBAR to a wallet. Anyone may pay in.
    function deposit(bytes32 id) external payable {
        Wallet storage w = wallets[id];
        if (w.key0 == address(0)) revert UnknownWallet();
        w.balance += msg.value;
        emit Deposited(id, msg.sender, msg.value);
    }

    /// @notice The digest both signatures sign. It binds the network, this
    ///         contract, the wallet, the operation, the next gas key and its
    ///         refill, and the wallet's nonce, so a signature can never be
    ///         used twice or anywhere else.
    function digest(bytes32 id, uint8 op, bytes32 a, bytes32 b, address nextGas, uint256 refill, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), id, op, a, b, nextGas, refill, nonce));
    }

    /// @notice Carry out a signed operation:
    ///         OP_SEND (a: address, b: tinybars),
    ///         OP_BUY_MESSAGES (a: messages, b: tinybars = messages × 0.1 HBAR),
    ///         OP_ROTATE_LMS (a: new LMS identifier, b: new LMS root),
    ///         OP_TRANSFER (a: another wallet's ID, b: tinybars),
    ///         OP_SET_PAYMENT_ADDRESS (treasury only; a: address).
    ///         Attached HBAR goes into the wallet first; then `refill` goes to
    ///         `nextGas`, then the operation runs.
    function execute(
        bytes32 id,
        uint8 op,
        bytes32 a,
        bytes32 b,
        address payable nextGas,
        uint256 refill,
        bytes calldata mldsaSig,
        bytes calldata lmsSig
    ) external payable {
        Wallet storage w = wallets[id];
        if (w.key0 == address(0)) revert UnknownWallet();
        if (msg.value > 0) {
            w.balance += msg.value;
            emit Deposited(id, msg.sender, msg.value);
        }
        uint64 nonce = w.nonce;
        _authorize(w, nonce, digest(id, op, a, b, nextGas, refill, nonce), mldsaSig, lmsSig);

        if (refill > 0) {
            if (w.balance < refill) {
                emit Failed(id, op, nonce, "refill");
            } else {
                w.balance -= refill;
                (bool ok,) = nextGas.call{value: refill}("");
                if (ok) {
                    emit GasRefilled(id, nextGas, refill, nonce);
                } else {
                    w.balance += refill;
                    emit Failed(id, op, nonce, "refill");
                }
            }
        }

        if (op == OP_SEND) {
            _send(w, id, payable(address(uint160(uint256(a)))), uint256(b), nonce);
        } else if (op == OP_BUY_MESSAGES) {
            uint256 messages = uint256(a);
            uint256 amount = uint256(b);
            if (messages == 0 || amount != messages * MESSAGE_PRICE || w.balance < amount) {
                return _fail(id, op, nonce, "balance");
            }
            w.balance -= amount;
            wallets[treasury].balance += amount;
            emit MessagesBought(id, messages, amount, nonce);
        } else if (op == OP_ROTATE_LMS) {
            w.lmsId = bytes16(a);
            w.lmsRoot = b;
            w.lmsBase = nonce + 1;
            emit LmsRotated(id, bytes16(a), b, nonce);
        } else if (op == OP_TRANSFER) {
            uint256 amount = uint256(b);
            if (a == id || w.balance < amount) return _fail(id, op, nonce, "balance");
            w.balance -= amount;
            wallets[a].balance += amount;
            emit Transferred(id, a, amount, nonce);
        } else if (op == OP_SET_PAYMENT_ADDRESS) {
            if (id != treasury) return _fail(id, op, nonce, "treasury");
            address pay = address(uint160(uint256(a)));
            if (pay == address(0) || paymentWindows[pay].since != 0) return _fail(id, op, nonce, "used");
            address old = paymentAddress;
            if (old != address(0)) paymentWindows[old].until = uint64(block.timestamp);
            paymentAddress = pay;
            paymentWindows[pay] = Window(uint64(block.timestamp), 0);
            emit PaymentAddressSet(pay, nonce);
        } else {
            _fail(id, op, nonce, "op");
        }
    }

    function _send(Wallet storage w, bytes32 id, address payable to, uint256 amount, uint64 nonce) private {
        if (w.balance < amount) return _fail(id, OP_SEND, nonce, "balance");
        w.balance -= amount;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) {
            w.balance += amount;
            return _fail(id, OP_SEND, nonce, "transfer");
        }
        emit Sent(id, to, amount, nonce);
    }

    /// @dev Both signatures over the digest, with the next one-time LMS key.
    function _authorize(
        Wallet storage w,
        uint64 nonce,
        bytes32 d,
        bytes calldata mldsaSig,
        bytes calldata lmsSig
    ) private {
        uint64 leaf = nonce - w.lmsBase;
        if (leaf >= 1024) revert OneTimeKeysUsedUp();
        uint32 q = LMS.leafOf(lmsSig);
        if (q != leaf) revert WrongOneTimeKey(leaf, q);
        bytes memory m = abi.encodePacked(d);
        if (!LMS.verify(w.lmsId, w.lmsRoot, m, lmsSig)) revert BadSignature();
        if (!mldsa.verify(w.key0, w.key1, m, mldsaSig, MLDSA_CONTEXT)) revert BadSignature();
        w.nonce = nonce + 1;
    }

    function _fail(bytes32 id, uint8 op, uint64 nonce, bytes32 reason) private {
        emit Failed(id, op, nonce, reason);
    }
}
