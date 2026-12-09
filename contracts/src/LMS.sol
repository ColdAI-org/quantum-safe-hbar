// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

/// @title LMS signature verification (RFC 8554), hash-based and post-quantum.
/// @notice One parameter set: LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4.
///         The tree holds 1,024 one-time keys. Signatures are 2,508 bytes.
/// @dev SHA-256 runs through the precompile at address 0x02. Every hash in a
///      Winternitz chain reuses one scratch buffer, written in place.
library LMS {
    uint32 internal constant LMS_SHA256_M32_H10 = 0x00000006;
    uint32 internal constant LMOTS_SHA256_N32_W4 = 0x00000003;
    uint256 internal constant H = 10;
    uint256 internal constant P = 67; // Winternitz chains for n = 32, w = 4
    uint256 internal constant SIG_LEN = 4 + (4 + 32 + P * 32) + 4 + H * 32; // 2,508

    error BadLmsSignature();

    /// @notice The one-time key index a signature claims to use.
    function leafOf(bytes calldata sig) internal pure returns (uint32 q) {
        if (sig.length != SIG_LEN) revert BadLmsSignature();
        q = uint32(bytes4(sig[0:4]));
    }

    /// @notice Whether `sig` is a valid LMS signature of `message` under the
    ///         public key (`id`, `root`).
    function verify(bytes16 id, bytes32 root, bytes memory message, bytes calldata sig) internal view returns (bool) {
        if (sig.length != SIG_LEN) return false;
        uint32 q = uint32(bytes4(sig[0:4]));
        if (uint32(bytes4(sig[4:8])) != LMOTS_SHA256_N32_W4) return false;
        uint256 lmsTypeAt = 4 + 4 + 32 + P * 32;
        if (uint32(bytes4(sig[lmsTypeAt:lmsTypeAt + 4])) != LMS_SHA256_M32_H10) return false;
        if (q >= (1 << H)) return false;

        bytes32 c = bytes32(sig[8:40]);
        bytes32 kc = _otsCandidate(id, q, c, message, sig[40:40 + P * 32]);

        // Leaf, then up the authentication path to the root.
        uint256 node = (1 << H) + q;
        bytes32 tmp = sha256(abi.encodePacked(id, uint32(node), uint16(0x8282), kc));
        uint256 pathAt = lmsTypeAt + 4;
        for (uint256 i = 0; i < H; i++) {
            bytes32 sibling = bytes32(sig[pathAt + i * 32:pathAt + i * 32 + 32]);
            if (node & 1 == 1) {
                tmp = sha256(abi.encodePacked(id, uint32(node >> 1), uint16(0x8383), sibling, tmp));
            } else {
                tmp = sha256(abi.encodePacked(id, uint32(node >> 1), uint16(0x8383), tmp, sibling));
            }
            node >>= 1;
        }
        return tmp == root;
    }

    /// @dev RFC 8554 Algorithm 4b: the candidate one-time public key.
    function _otsCandidate(bytes16 id, uint32 q, bytes32 c, bytes memory message, bytes calldata y)
        private
        view
        returns (bytes32)
    {
        bytes32 qHash = sha256(abi.encodePacked(id, q, uint16(0x8181), c, message));
        // Checksum over the 64 message digits, shifted left by ls = 4.
        uint256 sum = 0;
        for (uint256 i = 0; i < 64; i++) {
            sum += 15 - _digit(qHash, i);
        }
        uint256 cksm = sum << 4; // 16 bits: three more digits for p = 67

        // z values are hashed together at the end: id || q || D_PBLC || z[0..p].
        bytes memory pub = new bytes(16 + 4 + 2 + P * 32);
        assembly ("memory-safe") {
            let pp := add(pub, 32)
            mstore(pp, id)
            mstore(add(pp, 16), shl(224, q))
            mstore8(add(pp, 20), 0x80)
            mstore8(add(pp, 21), 0x80)
        }

        // Scratch: id (16) || q (4) || i (2) || j (1) || tmp (32) = 55 bytes.
        bytes memory buf = new bytes(55);
        assembly ("memory-safe") {
            let b := add(buf, 32)
            mstore(b, id)
            mstore(add(b, 16), shl(224, q))
        }
        uint256 yOff;
        assembly ("memory-safe") {
            yOff := y.offset
        }
        for (uint256 i = 0; i < P; i++) {
            uint256 a = i < 64 ? _digit(qHash, i) : (cksm >> (4 * (3 - (i - 64)))) & 15;
            uint256 yAt = yOff + i * 32;
            bool ok = true;
            assembly ("memory-safe") {
                let b := add(buf, 32)
                calldatacopy(add(b, 23), yAt, 32)
                mstore8(add(b, 20), shr(8, i))
                mstore8(add(b, 21), and(i, 0xff))
                for { let j := a } lt(j, 15) { j := add(j, 1) } {
                    mstore8(add(b, 22), j)
                    // hash in place: the output replaces tmp
                    ok := and(ok, staticcall(gas(), 0x02, b, 55, add(b, 23), 32))
                }
                mstore(add(add(pub, 32), add(22, mul(i, 32))), mload(add(b, 23)))
            }
            if (!ok) revert BadLmsSignature();
        }
        return sha256(pub);
    }

    /// @dev The i-th 4-bit digit of h, high nibble first.
    function _digit(bytes32 h, uint256 i) private pure returns (uint256) {
        return (uint256(uint8(h[i >> 1])) >> (4 * (1 - (i & 1)))) & 15;
    }
}
