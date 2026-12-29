// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {NotePoolStandIn} from "../contracts/NotePoolStandIn.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

contract NoteAcceptVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata proof, uint256[17] calldata) external pure {
        if (proof.length == 0) revert("no proof");
    }
}

contract NoteBindVerifier is IPolicyVerifier {
    bytes32 public expectedSighash;

    function bind(bytes32 expectedSighash_) external {
        expectedSighash = expectedSighash_;
    }

    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        if (proof.length != 1 || proof[0] != 0x01) revert("proof");
        (uint256 hi, uint256 lo) = Encoding.limbs(expectedSighash);
        if (input[2] != hi || input[3] != lo) revert("sighash");
    }
}

contract NotePoolStandInTest is Test {
    NoteAcceptVerifier verifier;
    PolicyStore store;
    NotePoolStandIn pool;

    bytes32 constant SECRET = bytes32(uint256(0x1111));
    bytes32 constant SPH = bytes32(uint256(0x2222));
    uint64 expiry;

    function setUp() public {
        verifier = new NoteAcceptVerifier();
        store = new PolicyStore(verifier);
        pool = new NotePoolStandIn(store, verifier);
        expiry = uint64(block.timestamp + 1 days);
    }

    function test_depositAndSpendPaysRecipient() public {
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint256 before = address(0xBEEF).balance;
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01");
        assertEq(address(0xBEEF).balance - before, amount);
        assertTrue(pool.spent(nullifier));
    }

    function test_replayReverts() public {
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint256 root = store.currentRoot();
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
        vm.expectRevert(NotePoolStandIn.AlreadySpent.selector);
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
    }

    function test_wrongSecretReverts() public {
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 other = bytes32(uint256(0x9999));
        bytes32 otherNullifier = pool.noteNullifier(other);
        uint256 root = store.currentRoot();
        vm.expectRevert(NotePoolStandIn.UnknownNote.selector);
        pool.spend(other, SPH, otherNullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
    }

    function test_expiredReverts() public {
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint256 root = store.currentRoot();
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(NotePoolStandIn.Expired.selector);
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
    }

    function test_feeCannotExceedNote() public {
        uint256 locked = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, locked, SPH);
        pool.deposit{value: locked}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint256 root = store.currentRoot();
        vm.expectRevert(NotePoolStandIn.UnknownNote.selector);
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), locked, address(0xFEE), 1, expiry, root, hex"01");
    }

    function test_sighashBindsRecipient() public {
        NoteBindVerifier binding = new NoteBindVerifier();
        PolicyStore local = new PolicyStore(binding);
        NotePoolStandIn localPool = new NotePoolStandIn(local, binding);
        uint256 amount = 1 ether;
        bytes32 commitment = localPool.noteCommitment(SECRET, amount, SPH);
        localPool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = localPool.noteNullifier(SECRET);
        bytes32 sighash = Encoding.noteSpendSighash(
            block.chainid, address(localPool), commitment, nullifier, address(0xBEEF), amount, address(0), 0, expiry
        );
        binding.bind(sighash);
        uint256 root = local.currentRoot();
        vm.expectRevert();
        localPool.spend(SECRET, SPH, nullifier, address(0xB0B), amount, address(0), 0, expiry, root, hex"01");
        localPool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
        assertEq(address(0xBEEF).balance, amount);
    }

    function test_staleRootReverts() public {
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        uint256 root = store.currentRoot();
        store.set(bytes32(uint256(0xA11CE)), bytes32(uint256(0xB0B)), 0, hex"01");
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        vm.expectRevert(PolicyStore.StaleRoot.selector);
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, root, hex"01");
    }

    function testFuzz_spendPaysExactAmount(uint96 raw) public {
        uint256 amount = bound(uint256(raw), 1, 10 ether);
        bytes32 secret = keccak256(abi.encode(raw, "note"));
        bytes32 commitment = pool.noteCommitment(secret, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        uint256 before = address(0xBEEF).balance;
        pool.spend(secret, SPH, pool.noteNullifier(secret), address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01");
        assertEq(address(0xBEEF).balance - before, amount);
        assertEq(address(pool).balance, 0);
    }
}
