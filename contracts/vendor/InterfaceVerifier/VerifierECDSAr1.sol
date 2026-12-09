// SPDX-License-Identifier: MIT
// ZKNOX Contracts

pragma solidity ^0.8.20;

import {P256} from "openzeppelin-contracts/contracts/utils/cryptography/P256.sol";
import {ISigVerifier} from "./IVerifier.sol";

/**
 * @dev ECDSA signature verifier that support P256 (secp256r1) keys.
 *
 * @custom:stateless
 */
contract ECDSAr1Verifier is ISigVerifier {

    function setKey(bytes memory pubkey) external pure returns (bytes memory) {
        return pubkey;
    }

    /// @inheritdoc ISigVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public view virtual returns (bytes4) {
        // Signature length may be 0x40 or 0x41.
        if (key.length == 0x40 && signature.length >= 0x40) {
            bytes32 qx = bytes32(key[0x00:0x20]);
            bytes32 qy = bytes32(key[0x20:0x40]);
            bytes32 r = bytes32(signature[0x00:0x20]);
            bytes32 s = bytes32(signature[0x20:0x40]);
            if (P256.verify(hash, r, s, qx, qy)) {
                return ISigVerifier.verify.selector;
            }
        }
        return 0xFFFFFFFF;
    }
}
