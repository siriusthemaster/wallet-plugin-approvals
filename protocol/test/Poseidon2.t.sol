// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {Poseidon2Compress} from "../contracts/libraries/Poseidon2Compress.sol";

contract Poseidon2Test is Test {
    function test_compressMatchesGnarkCrypto() public pure {
        uint256 got = Poseidon2Compress.compress(1, 2);
        assertEq(got, 0x23927976918cacff4850f47a852748216d73f6f4582093316723fc4481b6fb5f);
        uint256 zero = Poseidon2Compress.compress(0, 0);
        assertEq(zero, 0x0440d4ee8370b0cd0098bbc48e4b57cce27b1dbdc977f6c1b45c00064e29e374);
    }

    function test_compressGas() public {
        uint256 before = gasleft();
        Poseidon2Compress.compress(1, 2);
        emit log_named_uint("poseidon2 compress gas", before - gasleft());
    }
}
