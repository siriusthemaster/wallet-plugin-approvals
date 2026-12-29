// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {NotePoolStandIn} from "../contracts/NotePoolStandIn.sol";

contract NoteInvVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verify(bytes calldata proof, uint256[17] calldata) external pure {
        if (proof.length == 0) revert("no proof");
    }
}

contract NotePoolHandler is Test {
    NotePoolStandIn public pool;
    PolicyStore public store;
    bytes32 public sph = bytes32(uint256(0x2222));
    uint256 public locked;
    uint256 public paid;
    uint256 public nonce;
    bytes32[] public secrets;
    uint256[] public amounts;

    constructor(NotePoolStandIn pool_, PolicyStore store_) {
        pool = pool_;
        store = store_;
    }

    function deposit(uint96 raw) external {
        uint256 amount = bound(uint256(raw), 1, 1 ether);
        bytes32 secret = keccak256(abi.encode(nonce, "inv"));
        nonce += 1;
        bytes32 commitment = pool.noteCommitment(secret, amount, sph);
        try pool.deposit{value: amount}(commitment, sph) {
            locked += amount;
            secrets.push(secret);
            amounts.push(amount);
        } catch {}
    }

    function spend(uint256 index) external {
        if (secrets.length == 0) return;
        uint256 i = index % secrets.length;
        bytes32 secret = secrets[i];
        uint256 amount = amounts[i];
        bytes32 nullifier = pool.noteNullifier(secret);
        if (pool.spent(nullifier)) return;
        try pool.spend(
            secret,
            sph,
            nullifier,
            address(this),
            amount,
            address(0),
            0,
            uint64(block.timestamp + 1 days),
            store.currentRoot(),
            hex"01"
        ) {} catch {}
    }

    receive() external payable {
        paid += msg.value;
    }
}

contract NotePoolStandInInvariantTest is Test {
    NoteInvVerifier verifier;
    PolicyStore store;
    NotePoolStandIn pool;
    NotePoolHandler handler;

    function setUp() public {
        verifier = new NoteInvVerifier();
        store = new PolicyStore(verifier);
        pool = new NotePoolStandIn(store, verifier);
        handler = new NotePoolHandler(pool, store);
        vm.deal(address(handler), 100 ether);
        targetContract(address(handler));
    }

    function invariant_poolHoldsUnspentDeposits() public view {
        assertEq(address(pool).balance, handler.locked() - handler.paid());
    }
}
