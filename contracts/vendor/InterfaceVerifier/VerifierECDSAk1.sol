// SPDX-License-Identifier: MIT
// ZKNOX Contracts

pragma solidity ^0.8.25;

import {ISigVerifier} from "./IVerifier.sol";


/**
 * @dev ECDSA signature verifier that support P256 (secp256r1) keys.
 *
 * @custom:stateless
 */
contract ECDSAk1Verifier is ISigVerifier {

    function setKey(bytes memory pubkey) external pure returns (bytes memory) {
        return pubkey;
    }

    /// @inheritdoc ISigVerifier
    function verify(bytes calldata pubkey, bytes32 digest, bytes calldata sig) external pure returns (bytes4) {
        require(pubkey.length == 20, "bytes length != 20");

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }

        address recovered = ecrecover(digest, v, r, s);

        address preQuantumAddress;
        assembly {
            preQuantumAddress := shr(96, calldataload(pubkey.offset))
        }

        if (recovered == preQuantumAddress) {
            return ISigVerifier.verify.selector;
        }
        return 0xFFFFFFFF;
    }
}
