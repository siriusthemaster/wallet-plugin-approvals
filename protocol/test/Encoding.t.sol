// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

/// @notice Published draft vectors from ERCs pull 2413, confirmed with packed keccak.
contract EncodingTest is Test {
    bytes32 constant SECRET = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
    bytes32 constant DEFAULT_POLICY = bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    address constant ACCOUNT = address(0x3333333333333333333333333333333333333333);
    address constant STORE = address(0x4444444444444444444444444444444444444444);
    bytes32 constant NEW_COMMITMENT = bytes32(uint256(0x5555555555555555555555555555555555555555555555555555555555555555));

    function test_publishedDraftVectors() public pure {
        bytes32 policyKey = Encoding.policyKey(SECRET, DEFAULT_POLICY);
        assertEq(policyKey, 0x3e92e0db88d6afea9edc4eedf62fffa4d92bcdfc310dccbe943747fe8302e871);

        bytes32 salt = Encoding.salt(SECRET, 0);
        assertEq(salt, 0x59a5b643735e132b874d80ed619eb63aabf593807d5ccdda04d6345b51cb92bb);

        bytes32 slot = keccak256(abi.encode(policyKey, uint256(0)));
        assertEq(slot, 0x3ad5cfc75c4df19813296ba029c81c375e8c97557d4fb1a78e3c4b57cdb639f3);

        bytes32 senderPolicyHash = Encoding.senderPolicyHash(salt, policyKey);
        assertEq(senderPolicyHash, 0x8a5bbcfd29a621ad256fdbee7d85a94157d3bd98eb24a8a45ba8dd6e4ec65cbb);

        bytes32 senderCommitment = Encoding.senderCommitment(1, ACCOUNT);
        assertEq(senderCommitment, 0xfe62f05947d5bbb10f2a851d50c6df820af6b383a3abb6f7deb970ce22b150e8);

        bytes32 updateSighash = Encoding.updateSighash(1, STORE, policyKey, 0, NEW_COMMITMENT);
        assertEq(updateSighash, 0x15fcc82244b919c68ace4389637c7177275d59c9b6a31de3dc87077a61ba49f3);
    }

    function test_independentIndexVectors() public view {
        string memory json = vm.readFile("test/vectors/draft-keccak.json");
        assertEq(Encoding.policyKey(SECRET, DEFAULT_POLICY), vm.parseJsonBytes32(json, ".policyKey"));
        _checkIndex(json, ".indices.0", 0);
        _checkIndex(json, ".indices.1", 1);
        _checkIndex(json, ".indices.uint64Max", type(uint64).max);
    }

    function _checkIndex(string memory json, string memory path, uint64 index) internal pure {
        bytes32 salt = vm.parseJsonBytes32(json, string.concat(path, ".salt"));
        bytes32 sph = vm.parseJsonBytes32(json, string.concat(path, ".senderPolicyHash"));
        assertEq(Encoding.salt(SECRET, index), salt);
        assertEq(Encoding.senderPolicyHash(salt, Encoding.policyKey(SECRET, DEFAULT_POLICY)), sph);
    }

    function test_nonceIsEightBytes() public pure {
        bytes32 policyKey = Encoding.policyKey(SECRET, DEFAULT_POLICY);
        bytes32 eight = Encoding.updateSighash(1, STORE, policyKey, 0, NEW_COMMITMENT);
        bytes32 thirtyTwo = keccak256(abi.encodePacked(bytes8(uint64(1)), STORE, policyKey, bytes32(0), NEW_COMMITMENT));
        assertTrue(eight != thirtyTwo);
    }

    function testFuzz_saltDependsOnIndex(uint64 index) public pure {
        bytes32 a = Encoding.salt(SECRET, index);
        bytes32 b = Encoding.salt(SECRET, index);
        assertEq(a, b);
        if (index != type(uint64).max) {
            assertTrue(a != Encoding.salt(SECRET, index + 1));
        }
    }
}
