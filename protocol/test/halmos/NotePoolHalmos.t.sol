// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../../contracts/interfaces/IPolicyVerifier.sol";
import {NotePoolStandIn} from "../../contracts/NotePoolStandIn.sol";
import {Encoding} from "../../contracts/libraries/Encoding.sol";

contract NoteHalmosAccept is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

contract NoteHalmosBind is IPolicyVerifier {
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

/// @notice Symbolic checks against the real NotePoolStandIn.
/// Each check is paired with a mutation that removes the guard and must fail.
contract NotePoolHalmosTest is Test {
    bytes32 constant SECRET = bytes32(uint256(0x1111));
    bytes32 constant SPH = bytes32(uint256(0x2222));

    function check_replayReverts() public {
        NoteHalmosAccept verifier = new NoteHalmosAccept();
        PolicyStore store = new PolicyStore(verifier);
        NotePoolStandIn pool = new NotePoolStandIn(store, verifier);
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint64 expiry = type(uint64).max;
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01");
        // Extra balance so a missing replay guard can pay the recipient again.
        // Without that, a second spend would revert on the empty pool even if
        // the spent flag were ignored, and the mutation would not be detected.
        vm.deal(address(pool), amount);
        try pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01") {
            assert(false);
        } catch {
            assert(pool.spent(nullifier));
            assert(address(0xBEEF).balance == amount);
        }
    }

    function check_sighashBindsRecipient() public {
        NoteHalmosBind binding = new NoteHalmosBind();
        PolicyStore store = new PolicyStore(binding);
        NotePoolStandIn pool = new NotePoolStandIn(store, binding);
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        bytes32 nullifier = pool.noteNullifier(SECRET);
        uint64 expiry = type(uint64).max;
        bytes32 sighash = Encoding.noteSpendSighash(
            block.chainid, address(pool), commitment, nullifier, address(0xBEEF), amount, address(0), 0, expiry
        );
        binding.bind(sighash);
        try pool.spend(SECRET, SPH, nullifier, address(0xB0B), amount, address(0), 0, expiry, store.currentRoot(), hex"01") {
            assert(false);
        } catch {}
        pool.spend(SECRET, SPH, nullifier, address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01");
        assert(pool.spent(nullifier));
    }

    function check_expiredReverts() public {
        NoteHalmosAccept verifier = new NoteHalmosAccept();
        PolicyStore store = new PolicyStore(verifier);
        NotePoolStandIn pool = new NotePoolStandIn(store, verifier);
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        vm.warp(1_700_000_000);
        uint64 expiry = 1_699_999_999;
        try pool.spend(SECRET, SPH, pool.noteNullifier(SECRET), address(0xBEEF), amount, address(0), 0, expiry, store.currentRoot(), hex"01") {
            assert(false);
        } catch {
            assert(!pool.spent(pool.noteNullifier(SECRET)));
        }
    }

    function check_staleRootReverts() public {
        NoteHalmosAccept verifier = new NoteHalmosAccept();
        PolicyStore store = new PolicyStore(verifier);
        NotePoolStandIn pool = new NotePoolStandIn(store, verifier);
        uint256 amount = 1 ether;
        bytes32 commitment = pool.noteCommitment(SECRET, amount, SPH);
        pool.deposit{value: amount}(commitment, SPH);
        uint256 root = store.currentRoot();
        store.set(bytes32(uint256(0xA11CE)), bytes32(uint256(0xB0B)), 0, hex"01");
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        try pool.spend(SECRET, SPH, pool.noteNullifier(SECRET), address(0xBEEF), amount, address(0), 0, type(uint64).max, root, hex"01") {
            assert(false);
        } catch {
            assert(!pool.spent(pool.noteNullifier(SECRET)));
        }
    }
}
