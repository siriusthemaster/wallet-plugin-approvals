// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Verifier} from "./verifier/Groth16Verifier.sol";

/// @notice Adapter around the generated Groth16 verifier.
/// @dev The identifier is the runtime code hash of the generated verifier.
/// That bytecode embeds the verifying key, so a new setup changes the identifier.
/// The proof system is Groth16 over BLS12-381, not BN254. It is pairing
/// based and uses a local trusted setup. It is not a hash-based proof.
contract PolicyVerifier is IPolicyVerifier {
    Verifier public immutable inner;

    error EmptyVerifier();

    constructor(Verifier inner_) {
        if (address(inner_).codehash == bytes32(0)) revert EmptyVerifier();
        inner = inner_;
    }

    function verifierId() external view returns (bytes32) {
        return address(inner).codehash;
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        inner.verifyProof(proof, input);
    }
}
