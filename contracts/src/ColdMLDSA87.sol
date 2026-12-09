// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 ColdAI LLC
pragma solidity ^0.8.30;

import {
    shake256Any, f1600Fast170, _absorbFast170, _squeezeBlockFast170
} from "../vendor/zknox/ZKNOX_shake_fast.sol";

/// @title ML-DSA-87 verifier (FIPS 204, NIST security category 5)
/// @notice Checks ML-DSA-87 signatures with a context string against an
///         expanded public key held in two SSTORE2 data contracts:
///         tr ‖ NTT(t1·2^13) (8 polynomials) ‖ Â (56 polynomials, row by row).
///         Every polynomial is 256 coefficients of 23 bits, most significant
///         bit first (736 bytes). Chunk 0 holds tr, the t̂ polynomials and Â's
///         first 25 polynomials (24,352 bytes); chunk 1 the other 31 (22,816).
/// @dev The arithmetic is FIPS 204 as written: one coefficient per word,
///      mulmod for products, lazy additions, no Montgomery form. SHAKE256 runs
///      on the Keccak-f[1600] helper that ZKNOX's verifier uses
///      (fireblocks-labs/evm-ml-dsa-verifier), bound by its code hash.
///      The reference model of this contract is `verify_expanded` in
///      crates/cq-wallet/src/mldsa.rs; tests compare both with libcrux.
contract ColdMLDSA87 {
    uint256 public constant SIGNATURE_LENGTH = 4627;
    uint256 public constant CHUNK0_LENGTH = 24352;
    uint256 public constant CHUNK1_LENGTH = 22816;

    /// @notice keccak256 of the Keccak-f[1600] helper's runtime code (the one
    ///         ZKNOX_dilithium binds to: fireblocks-labs/evm-ml-dsa-verifier, cca262b).
    bytes32 internal constant F1600_CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

    /// @dev ζ^brv8(m) mod q for m = 0..255 (ζ = 1753), 4 bytes each, big-endian.
    bytes internal constant ZETAS = hex"0000000100495e020039756700396569004f062b0053df73004fe033004f066b0076b1ae00360dd50028edb000207fe4003972830070894a00088192006d3dc8004c72940041e0b40028a3d20066528a004a18a700794034000a52ee006b7d81004e9f1d001a2877002571df001649ee007611bd00492bb7002af6970022d8d50036f72a0030911e0029d13f004926730050685f002010a2003887f70011b2c3000603a4000e2bed0010b72c004a5f35001f9d1500428cd4003177f40020e61200341c1d001ad873007366810049553f003952f60062564a0065ad0500439a1c0053aa5f0030b62200087f38003b0e6d002c83da001c496e00330e2b001c5b70002ee3f100137eb90057a930003ac6ef003fd54c004eb2ea00503ee1007bb175002648b4001ef256001d90a20045a6d4002ae59b0052589c006ef1f5003f72880017510200075d59001187ba0052aca900773e9e000296d8002592ec004cff1200404ce8004aa582001e54e6004f16c1001a7e790003978f004e48170031b859005884cc001b4827005b63d0005d787a0035225e00400c7e006c09d1005bd532006bc4d300258ecb002e534c00097a6c003b8820006d285c002ca4f800337caa0014b2a0005585360028f1860055795d004af67000234a860075e8260078de660005528c007adf59000f6e17005bf3da00459b7e00628b34005dbecb001a9e7b000006d9006257c500574b3c0069a8ef002898380064b5fe007ef8f5002a4e7800120a23000154a80009b7ff00435e8700437ff8005cd5b4004dc04e004728af007f735d000c8d0d000f66d5005a6d800061ab9800185d9600437f310046829800662960004bd5790028de0600465d8d0049b0e30009b434007c0db3005a68b000409ba90064d3d50021762a0065859100246e390048c39b007bc759004f585900392db2002309230012eb6700454df20030c31c002854240013232e007faf80002dbfcb00022a0b007e832c0026587a006b337500095b76006be1cc005e061e0078e00d00628c37003da604004ae53c001f1d68006330bb007361b8005ea06c00671ac700201fc6005ba4ff0060d7720008f201006de02400080e6d0056038e00695688001e6d3e002603bd006a9dfa0007c017006dbfd40074d0bd0063e1e300519573007ab60d002867ba002decd40058018c003f4cf5000b700900427e23003cbd370027333300673957001a4b5d00196926001ef2060011c14e004c76c8003cf42f007fb19a006af66c002e1669003352d6000347600008526000741e78002f6316006f0a110007c0f100776d0b000d1ff000345824000223d40068c559005e8885002faa320023fc65005e69420051e0ed0065adb3002ca5e60079e1fe007b40640035e1dd00433aac00464ade001cfe140073f1ce0010170e0074b6d7";

    address public immutable f1600;

    error BadHelper();

    constructor(address helper) {
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        f1600 = helper;
    }

    /// @notice FIPS 204 ML-DSA.Verify(pk, m, σ, ctx) for the key in `key0`, `key1`.
    function verify(address key0, address key1, bytes calldata m, bytes calldata sig, bytes calldata ctx)
        external
        view
        returns (bool)
    {
        if (sig.length != SIGNATURE_LENGTH || ctx.length > 255) return false;
        if (key0.code.length != CHUNK0_LENGTH + 1 || key1.code.length != CHUNK1_LENGTH + 1) return false;
        if (f1600.codehash != F1600_CODEHASH) revert BadHelper();

        uint256[8] memory hint;
        bool ok = true;
        // z: 7 polynomials; c; one accumulator; one row of packed polynomials
        // (Â_i0..Â_i6, t̂_i) plus slack.
        uint256 zp;
        uint256 cp;
        uint256 ap;
        uint256 pb;
        assembly ("memory-safe") {
            zp := mload(0x40)
            cp := add(zp, 57344)
            ap := add(cp, 8192)
            pb := add(ap, 8192)
            mstore(0x40, add(pb, 5920))
            calldatacopy(cp, calldatasize(), 8192)

            // h: FIPS 204 Algorithm 21 (HintBitUnpack), ω = 75, k = 8, one
            // 256-bit mask per polynomial.
            let hOff := add(sig.offset, 4544)
            let index := 0
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                let limit := byte(0, calldataload(add(hOff, add(75, i))))
                if or(lt(limit, index), gt(limit, 75)) {
                    ok := 0
                    break
                }
                let first := index
                let prev := 0
                let bits := 0
                for {} lt(index, limit) { index := add(index, 1) } {
                    let pos := byte(0, calldataload(add(hOff, index)))
                    if and(gt(index, first), iszero(gt(pos, prev))) {
                        ok := 0
                        break
                    }
                    bits := or(bits, shl(pos, 1))
                    prev := pos
                }
                if iszero(ok) { break }
                mstore(add(hint, shl(5, i)), bits)
            }
            if ok {
                for {} lt(index, 75) { index := add(index, 1) } {
                    if byte(0, calldataload(add(hOff, index))) {
                        ok := 0
                        break
                    }
                }
            }

            // z: 20-bit fields f, little-endian; z = γ1 − f, kept in [0, 2q)
            // (+ q) for the lazy NTT. ‖z‖∞ < γ1 − β  ⟺  f ∈ [121, 1048455].
            if ok {
                function bswap(w) -> v {
                    v := or(shr(8, and(w, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)), shl(8, and(w, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)))
                    v := or(shr(16, and(v, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)), shl(16, and(v, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)))
                    v := or(shr(32, and(v, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)), shl(32, and(v, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)))
                    v := or(shr(64, and(v, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)), shl(64, and(v, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)))
                    v := or(shr(128, v), shl(128, v))
                }
                let zOff := add(sig.offset, 64)
                let bad := 0
                // 149 groups of 30 bytes (12 coefficients), then 10 bytes (4)
                for { let t := 0 } lt(t, 149) { t := add(t, 1) } {
                    let v := bswap(calldataload(add(zOff, mul(t, 30))))
                    let p := add(zp, mul(t, 384))
                    {
                        let f := and(v, 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 0), sub(8904705, f))
                    }
                    {
                        let f := and(shr(20, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 32), sub(8904705, f))
                    }
                    {
                        let f := and(shr(40, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 64), sub(8904705, f))
                    }
                    {
                        let f := and(shr(60, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 96), sub(8904705, f))
                    }
                    {
                        let f := and(shr(80, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 128), sub(8904705, f))
                    }
                    {
                        let f := and(shr(100, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 160), sub(8904705, f))
                    }
                    {
                        let f := and(shr(120, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 192), sub(8904705, f))
                    }
                    {
                        let f := and(shr(140, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 224), sub(8904705, f))
                    }
                    {
                        let f := and(shr(160, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 256), sub(8904705, f))
                    }
                    {
                        let f := and(shr(180, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 288), sub(8904705, f))
                    }
                    {
                        let f := and(shr(200, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 320), sub(8904705, f))
                    }
                    {
                        let f := and(shr(220, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 352), sub(8904705, f))
                    }
                }
                {
                    let v := bswap(calldataload(add(zOff, 4470)))
                    let p := add(zp, 57216)
                    {
                        let f := and(v, 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 0), sub(8904705, f))
                    }
                    {
                        let f := and(shr(20, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 32), sub(8904705, f))
                    }
                    {
                        let f := and(shr(40, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 64), sub(8904705, f))
                    }
                    {
                        let f := and(shr(60, v), 0xfffff)
                        bad := or(bad, iszero(lt(sub(f, 121), 1048335)))
                        mstore(add(p, 96), sub(8904705, f))
                    }
                }
                if bad { ok := 0 }
            }
        }
        if (!ok) return false;

        // μ = SHAKE256(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ m, 64)
        bytes memory hin = new bytes(1088); // μ ‖ w1Encode(w1)
        {
            bytes memory trm = new bytes(66 + ctx.length + m.length);
            assembly ("memory-safe") {
                let d := add(trm, 32)
                extcodecopy(key0, d, 1, 64)
                mstore8(add(d, 64), 0)
                mstore8(add(d, 65), ctx.length)
                calldatacopy(add(d, 66), ctx.offset, ctx.length)
                calldatacopy(add(add(d, 66), ctx.length), m.offset, m.length)
            }
            bytes memory mu = shake256Any(trm, 64, f1600);
            assembly ("memory-safe") {
                mstore(add(hin, 32), mload(add(mu, 32)))
                mstore(add(hin, 64), mload(add(mu, 64)))
            }
        }

        _sampleInBall(sig[0:64], cp);

        bytes memory zt = ZETAS;
        assembly ("memory-safe") {
            let ztp := add(zt, 32)

            // FIPS 204 Algorithm 41. Inputs < 2q; additions are lazy (below
            // 10q after eight layers) and mulmod reduces fully. Unrolled four
            // butterflies at a time; the last two layers one group at a time.
            function ntt(p, z_) {
                let zi := 0
                let end := add(p, 8192)
                for { let len := 128 } gt(len, 2) { len := shr(1, len) } {
                    let lb := shl(5, len)
                    for { let s := p } lt(s, end) { s := add(s, shl(1, lb)) } {
                        zi := add(zi, 1)
                        let z := shr(224, mload(add(z_, shl(2, zi))))
                        let e := add(s, lb)
                        for { let a := s } lt(a, e) { a := add(a, 128) } {
                            let b := add(a, lb)
                            {
                                let t := mulmod(z, mload(b), 8380417)
                                let x := mload(a)
                                mstore(b, sub(add(x, 8380417), t))
                                mstore(a, add(x, t))
                            }
                            {
                                let t := mulmod(z, mload(add(b, 32)), 8380417)
                                let x := mload(add(a, 32))
                                mstore(add(b, 32), sub(add(x, 8380417), t))
                                mstore(add(a, 32), add(x, t))
                            }
                            {
                                let t := mulmod(z, mload(add(b, 64)), 8380417)
                                let x := mload(add(a, 64))
                                mstore(add(b, 64), sub(add(x, 8380417), t))
                                mstore(add(a, 64), add(x, t))
                            }
                            {
                                let t := mulmod(z, mload(add(b, 96)), 8380417)
                                let x := mload(add(a, 96))
                                mstore(add(b, 96), sub(add(x, 8380417), t))
                                mstore(add(a, 96), add(x, t))
                            }
                        }
                    }
                }
                for { let s := p } lt(s, end) { s := add(s, 128) } {
                    zi := add(zi, 1)
                    let z := shr(224, mload(add(z_, shl(2, zi))))
                    {
                        let t := mulmod(z, mload(add(s, 64)), 8380417)
                        let x := mload(s)
                        mstore(add(s, 64), sub(add(x, 8380417), t))
                        mstore(s, add(x, t))
                    }
                    {
                        let t := mulmod(z, mload(add(s, 96)), 8380417)
                        let x := mload(add(s, 32))
                        mstore(add(s, 96), sub(add(x, 8380417), t))
                        mstore(add(s, 32), add(x, t))
                    }
                }
                for { let s := p } lt(s, end) { s := add(s, 128) } {
                    zi := add(zi, 1)
                    {
                        let z := shr(224, mload(add(z_, shl(2, zi))))
                        {
                            let t := mulmod(z, mload(add(s, 32)), 8380417)
                            let x := mload(s)
                            mstore(add(s, 32), sub(add(x, 8380417), t))
                            mstore(s, add(x, t))
                        }
                    }
                    zi := add(zi, 1)
                    let z := shr(224, mload(add(z_, shl(2, zi))))
                    {
                        let t := mulmod(z, mload(add(s, 96)), 8380417)
                        let x := mload(add(s, 64))
                        mstore(add(s, 96), sub(add(x, 8380417), t))
                        mstore(add(s, 64), add(x, t))
                    }
                }
            }

            // FIPS 204 Algorithm 42 without the final 256⁻¹ (applied in
            // UseHint): w[j+len] = −ζ·(t − u) = ζ·(u − t). Inputs < q; sums stay
            // below 256q < 1024q.
            function intt(p, z_) {
                let qbig := shl(10, 8380417)
                let zi := 256
                let end := add(p, 8192)
                for { let s := p } lt(s, end) { s := add(s, 128) } {
                    zi := sub(zi, 1)
                    {
                        let z := shr(224, mload(add(z_, shl(2, zi))))
                        {
                            let t := mload(s)
                            let u := mload(add(s, 32))
                            mstore(s, add(t, u))
                            mstore(add(s, 32), mulmod(z, add(u, sub(qbig, t)), 8380417))
                        }
                    }
                    zi := sub(zi, 1)
                    let z := shr(224, mload(add(z_, shl(2, zi))))
                    {
                        let t := mload(add(s, 64))
                        let u := mload(add(s, 96))
                        mstore(add(s, 64), add(t, u))
                        mstore(add(s, 96), mulmod(z, add(u, sub(qbig, t)), 8380417))
                    }
                }
                for { let s := p } lt(s, end) { s := add(s, 128) } {
                    zi := sub(zi, 1)
                    let z := shr(224, mload(add(z_, shl(2, zi))))
                    {
                        let t := mload(s)
                        let u := mload(add(s, 64))
                        mstore(s, add(t, u))
                        mstore(add(s, 64), mulmod(z, add(u, sub(qbig, t)), 8380417))
                    }
                    {
                        let t := mload(add(s, 32))
                        let u := mload(add(s, 96))
                        mstore(add(s, 32), add(t, u))
                        mstore(add(s, 96), mulmod(z, add(u, sub(qbig, t)), 8380417))
                    }
                }
                for { let len := 4 } lt(len, 256) { len := shl(1, len) } {
                    let lb := shl(5, len)
                    for { let s := p } lt(s, end) { s := add(s, shl(1, lb)) } {
                        zi := sub(zi, 1)
                        let z := shr(224, mload(add(z_, shl(2, zi))))
                        let e := add(s, lb)
                        for { let a := s } lt(a, e) { a := add(a, 128) } {
                            let b := add(a, lb)
                            {
                                let t := mload(a)
                                let u := mload(b)
                                mstore(a, add(t, u))
                                mstore(b, mulmod(z, add(u, sub(qbig, t)), 8380417))
                            }
                            {
                                let t := mload(add(a, 32))
                                let u := mload(add(b, 32))
                                mstore(add(a, 32), add(t, u))
                                mstore(add(b, 32), mulmod(z, add(u, sub(qbig, t)), 8380417))
                            }
                            {
                                let t := mload(add(a, 64))
                                let u := mload(add(b, 64))
                                mstore(add(a, 64), add(t, u))
                                mstore(add(b, 64), mulmod(z, add(u, sub(qbig, t)), 8380417))
                            }
                            {
                                let t := mload(add(a, 96))
                                let u := mload(add(b, 96))
                                mstore(add(a, 96), add(t, u))
                                mstore(add(b, 96), mulmod(z, add(u, sub(qbig, t)), 8380417))
                            }
                        }
                    }
                }
            }

            // Polynomial p of the key (t̂: 0–7, Â: 8–63) into dst.
            function loadPoly(p, dst, k0, k1) {
                switch lt(p, 33)
                case 1 { extcodecopy(k0, dst, add(65, mul(p, 736)), 736) }
                default { extcodecopy(k1, dst, add(1, mul(sub(p, 33), 736)), 736) }
            }

            // acc = (Σ_j Â_ij ∘ ẑ_j − ĉ ∘ t̂_i) mod q for one row, coefficient by
            // coefficient (8 per 23-byte group): ẑ, ĉ < 10q, so the sum stays
            // below 70q² and 10q² keeps the difference positive.
            function row(i, rb, zp_, cp_, ap_, k0, k1) {
                for { let j := 0 } lt(j, 7) { j := add(j, 1) } {
                    loadPoly(add(8, add(mul(i, 7), j)), add(rb, mul(j, 736)), k0, k1)
                }
                loadPoly(i, add(rb, 5152), k0, k1)
                let qq := 702313890938890
                for { let g := 0 } lt(g, 32) { g := add(g, 1) } {
                    let o := add(rb, mul(g, 23))
                    let n0 := shl(8, g)
                    let w0 := mload(o)
                    let w1 := mload(add(o, 736))
                    let w2 := mload(add(o, 1472))
                    let w3 := mload(add(o, 2208))
                    let w4 := mload(add(o, 2944))
                    let w5 := mload(add(o, 3680))
                    let w6 := mload(add(o, 4416))
                    let wt := mload(add(o, 5152))
                    {
                        let zq := add(zp_, add(n0, 0))
                        let acc := add(add(add(add(add(add(mul(shr(233, w0), mload(zq)), mul(shr(233, w1), mload(add(zq, 8192)))), mul(shr(233, w2), mload(add(zq, 16384)))), mul(shr(233, w3), mload(add(zq, 24576)))), mul(shr(233, w4), mload(add(zq, 32768)))), mul(shr(233, w5), mload(add(zq, 40960)))), mul(shr(233, w6), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 0)), mod(sub(add(acc, qq), mul(shr(233, wt), mload(add(cp_, add(n0, 0))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 32))
                        let acc := add(add(add(add(add(add(mul(and(shr(210, w0), 0x7fffff), mload(zq)), mul(and(shr(210, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(210, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(210, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(210, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(210, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(210, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 32)), mod(sub(add(acc, qq), mul(and(shr(210, wt), 0x7fffff), mload(add(cp_, add(n0, 32))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 64))
                        let acc := add(add(add(add(add(add(mul(and(shr(187, w0), 0x7fffff), mload(zq)), mul(and(shr(187, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(187, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(187, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(187, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(187, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(187, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 64)), mod(sub(add(acc, qq), mul(and(shr(187, wt), 0x7fffff), mload(add(cp_, add(n0, 64))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 96))
                        let acc := add(add(add(add(add(add(mul(and(shr(164, w0), 0x7fffff), mload(zq)), mul(and(shr(164, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(164, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(164, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(164, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(164, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(164, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 96)), mod(sub(add(acc, qq), mul(and(shr(164, wt), 0x7fffff), mload(add(cp_, add(n0, 96))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 128))
                        let acc := add(add(add(add(add(add(mul(and(shr(141, w0), 0x7fffff), mload(zq)), mul(and(shr(141, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(141, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(141, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(141, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(141, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(141, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 128)), mod(sub(add(acc, qq), mul(and(shr(141, wt), 0x7fffff), mload(add(cp_, add(n0, 128))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 160))
                        let acc := add(add(add(add(add(add(mul(and(shr(118, w0), 0x7fffff), mload(zq)), mul(and(shr(118, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(118, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(118, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(118, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(118, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(118, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 160)), mod(sub(add(acc, qq), mul(and(shr(118, wt), 0x7fffff), mload(add(cp_, add(n0, 160))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 192))
                        let acc := add(add(add(add(add(add(mul(and(shr(95, w0), 0x7fffff), mload(zq)), mul(and(shr(95, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(95, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(95, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(95, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(95, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(95, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 192)), mod(sub(add(acc, qq), mul(and(shr(95, wt), 0x7fffff), mload(add(cp_, add(n0, 192))))), 8380417))
                    }
                    {
                        let zq := add(zp_, add(n0, 224))
                        let acc := add(add(add(add(add(add(mul(and(shr(72, w0), 0x7fffff), mload(zq)), mul(and(shr(72, w1), 0x7fffff), mload(add(zq, 8192)))), mul(and(shr(72, w2), 0x7fffff), mload(add(zq, 16384)))), mul(and(shr(72, w3), 0x7fffff), mload(add(zq, 24576)))), mul(and(shr(72, w4), 0x7fffff), mload(add(zq, 32768)))), mul(and(shr(72, w5), 0x7fffff), mload(add(zq, 40960)))), mul(and(shr(72, w6), 0x7fffff), mload(add(zq, 49152))))
                        mstore(add(ap_, add(n0, 224)), mod(sub(add(acc, qq), mul(and(shr(72, wt), 0x7fffff), mload(add(cp_, add(n0, 224))))), 8380417))
                    }
                }
            }

            ntt(cp, ztp)
            for { let j := 0 } lt(j, 7) { j := add(j, 1) } { ntt(add(zp, shl(13, j)), ztp) }

            let w1p := add(hin, 96)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                // w'_i = NTT⁻¹(Σ_j Â_ij ∘ ẑ_j − ĉ ∘ t̂_i)
                row(i, pb, zp, cp, ap, key0, key1)
                intt(ap, ztp)
                // FIPS 204 Decompose + UseHint (Algorithms 36, 40), γ2 = (q−1)/32,
                // after the 256⁻¹ the inverse NTT left out: r1 = ⌊(r + γ2 − 1)/2γ2⌋
                // (16 wraps to 0), r0 > 0 ⟺ 0 < r mod 2γ2 ≤ γ2; a hint adds 1 if
                // r0 > 0, else 15, mod 16. Packed 4 bits per coefficient.
                let hb := mload(add(hint, shl(5, i)))
                let out := add(w1p, shl(7, i))
                for { let n := 0 } lt(n, 256) { n := add(n, 2) } {
                    let r := mulmod(mload(add(ap, shl(5, n))), 8347681, 8380417)
                    let lo := and(add(div(add(r, 261887), 523776), mul(and(shr(n, hb), 1), add(1, mul(14, iszero(lt(sub(mod(r, 523776), 1), 261888)))))), 15)
                    r := mulmod(mload(add(ap, shl(5, add(n, 1)))), 8347681, 8380417)
                    let hi := and(add(div(add(r, 261887), 523776), mul(and(shr(add(n, 1), hb), 1), add(1, mul(14, iszero(lt(sub(mod(r, 523776), 1), 261888)))))), 15)
                    mstore8(add(out, shr(1, n)), or(lo, shl(4, hi)))
                }
            }
        }

        // c̃' = SHAKE256(μ ‖ w1Encode(w1), 64) must equal c̃.
        bytes memory c2 = shake256Any(hin, 64, f1600);
        bytes32 a0;
        bytes32 a1;
        assembly ("memory-safe") {
            a0 := mload(add(c2, 32))
            a1 := mload(add(c2, 64))
        }
        return a0 == bytes32(sig[0:32]) && a1 == bytes32(sig[32:64]);
    }

    /// @dev FIPS 204 Algorithm 29 (SampleInBall) with τ = 60 and ρ = c̃ (64
    ///      bytes), written into the zeroed polynomial at `cp`.
    function _sampleInBall(bytes calldata cTilde, uint256 cp) internal view {
        bytes memory ct = cTilde;
        bytes memory blk = shake256Any(ct, 136, f1600);
        uint256 blkPtr;
        uint256 signs;
        assembly ("memory-safe") {
            blkPtr := add(blk, 32)
            for { let b := 0 } lt(b, 8) { b := add(b, 1) } {
                signs := or(signs, shl(shl(3, b), byte(0, mload(add(blkPtr, b)))))
            }
        }
        uint256 pos = 8;
        uint256[25] memory st;
        bool sponge;
        for (uint256 i = 196; i < 256; i++) {
            uint256 j;
            while (true) {
                if (pos == 136) {
                    // past the first block: run the sponge (rarely needed)
                    if (!sponge) {
                        _absorbFast170(st, ct, f1600);
                        sponge = true;
                    }
                    f1600Fast170(st, f1600);
                    _squeezeBlockFast170(st, blkPtr);
                    pos = 0;
                }
                assembly ("memory-safe") {
                    j := byte(0, mload(add(blkPtr, pos)))
                }
                pos++;
                if (j <= i) break;
            }
            assembly ("memory-safe") {
                let pj := add(cp, shl(5, j))
                mstore(add(cp, shl(5, i)), mload(pj))
                switch and(signs, 1)
                case 0 { mstore(pj, 1) }
                default { mstore(pj, 8380416) }
                signs := shr(1, signs)
            }
        }
    }
}
