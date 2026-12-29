// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";

contract InvariantVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verify(bytes calldata proof, uint256[17] calldata) external pure {
        if (proof.length == 0) revert("no proof");
    }
}

contract StoreHandler is Test {
    PolicyStore public store;
    bytes32 public key = bytes32(uint256(0x5151));
    bytes32 public last;
    uint64 public seenNonce;

    constructor(PolicyStore store_) {
        store = store_;
    }

    function rotate(bytes32 next) external {
        if (next == bytes32(0) || next == key) return;
        uint32 low = 0;
        try store.set(key, next, low, hex"01") {
            last = next;
            seenNonce += 1;
        } catch {}
    }

    function tryZero() external {
        try store.set(key, bytes32(0), 0, hex"01") {} catch {}
    }

    function tryRestoreDefault() external {
        try store.set(key, key, 0, hex"01") {} catch {}
    }
}

contract PolicyStoreInvariantTest is Test {
    PolicyStore store;
    StoreHandler handler;

    function setUp() public {
        store = new PolicyStore(new InvariantVerifier());
        handler = new StoreHandler(store);
        targetContract(address(handler));
    }

    function invariant_commitmentNeverReturnsToZero() public view {
        bytes32 stored = store.policyCommitments(handler.key());
        if (handler.seenNonce() > 0) {
            assertTrue(stored != bytes32(0));
            assertEq(stored, handler.last());
        }
        assertEq(store.nonces(handler.key()), handler.seenNonce());
    }

    function invariant_defaultPolicyIsNotRestored() public view {
        bytes32 stored = store.policyCommitments(handler.key());
        assertTrue(stored != handler.key());
    }

    function invariant_currentRootRemainsUsable() public view {
        store.requireRecentRoot(store.currentRoot());
    }
}
