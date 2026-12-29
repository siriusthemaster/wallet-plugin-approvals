// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {Verifier} from "../contracts/verifier/Groth16Verifier.sol";

contract VerifierSmokeTest is Test {
    function test_generatedVerifierRejectsEmptyProof() public {
        Verifier verifier = new Verifier();
        uint256[17] memory input;
        vm.expectRevert();
        verifier.verifyProof(hex"", input);
    }
}
