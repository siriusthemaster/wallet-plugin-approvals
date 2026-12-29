// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {AccountFactory} from "../contracts/AccountFactory.sol";
import {StealthAccount} from "../contracts/StealthAccount.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

contract AcceptVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

contract PolicyStoreTest is Test {
    AcceptVerifier verifier;
    PolicyStore store;
    AccountFactory factory;

    bytes32 constant KEY = bytes32(uint256(0xA11CE));
    bytes32 constant NEXT = bytes32(uint256(0xB0B));
    uint64 constant EXPIRY = type(uint64).max;

    function setUp() public {
        verifier = new AcceptVerifier();
        store = new PolicyStore(verifier);
        factory = new AccountFactory(store, verifier);
    }

    function test_policyCommitmentsIsSlotZero() public {
        store.set(KEY, NEXT, 0, hex"01");
        bytes32 slot = keccak256(abi.encode(KEY, uint256(0)));
        assertEq(vm.load(address(store), slot), NEXT);
        assertEq(store.policyCommitments(KEY), NEXT);
        assertEq(store.nonces(KEY), 1);
    }

    function test_zeroCommitmentRejected() public {
        vm.expectRevert(PolicyStore.ZeroCommitment.selector);
        store.set(KEY, bytes32(0), 0, hex"01");
    }

    function test_defaultPolicyCannotBeRestored() public {
        vm.expectRevert(PolicyStore.DefaultPolicyRestore.selector);
        store.set(KEY, KEY, 0, hex"01");
    }

    function test_activeCommitmentDefaultsToKey() public view {
        assertEq(store.activeCommitment(KEY), KEY);
    }

    function test_currentRootStaysValidWithoutCheckpoint() public {
        uint256 root = store.currentRoot();
        vm.roll(vm.getBlockNumber() + store.MAX_ROOT_AGE() + 5);
        store.requireRecentRoot(root);
    }

    function test_replacedRootValidThroughWindow() public {
        uint256 root = store.currentRoot();
        store.set(KEY, NEXT, 0, hex"01");
        vm.roll(vm.getBlockNumber() + store.MAX_ROOT_AGE());
        store.requireRecentRoot(root);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(PolicyStore.StaleRoot.selector);
        store.requireRecentRoot(root);
    }

    function test_unknownRootRejected() public {
        vm.expectRevert(PolicyStore.UnknownRoot.selector);
        store.requireRecentRoot(123);
    }

    function test_wrongLowLeafRejected() public {
        store.set(KEY, NEXT, 0, hex"01");
        bytes32 other = bytes32(uint256(0xA11CF));
        // KEY is already the sentinel successor, so index 0 is no longer the low leaf.
        vm.expectRevert(PolicyStore.BadLowLeaf.selector);
        store.set(other, NEXT, 0, hex"01");
    }

    function test_sharedPrefixKeysBothRotate() public {
        bytes32 a = bytes32(uint256(0x1122334400000000000000000000000000000000000000000000000000000001));
        bytes32 b = bytes32(uint256(0x1122334400000000000000000000000000000000000000000000000000000002));
        store.set(a, NEXT, 0, hex"01");
        uint32 low = 0;
        if (a < b) low = 1;
        store.set(b, NEXT, low, hex"01");
        assertEq(store.policyCommitments(a), NEXT);
        assertEq(store.policyCommitments(b), NEXT);
    }

    function test_concurrentInsertsNeedAFreshLowLeaf() public {
        bytes32 first = bytes32(uint256(0x1001));
        bytes32 second = bytes32(uint256(0x1002));
        // Both keys sit after the sentinel, so both cite low leaf 0.
        store.set(first, NEXT, 0, hex"01");
        vm.expectRevert(PolicyStore.BadLowLeaf.selector);
        store.set(second, NEXT, 0, hex"01");
        // The failed insert can be retried once the predecessor is read again.
        store.set(second, NEXT, 1, hex"01");
        assertEq(store.policyCommitments(second), NEXT);
    }

    function test_setGas() public {
        uint256 before = gasleft();
        store.set(KEY, NEXT, 0, hex"01");
        emit log_named_uint("set insert gas", before - gasleft());
        before = gasleft();
        store.set(KEY, bytes32(uint256(0xC0C)), 0, hex"01");
        emit log_named_uint("set update gas", before - gasleft());
    }

    function test_factoryPredictMatchesCreate() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(1)), KEY);
        address predicted = factory.predict(sph);
        address created = factory.create(sph);
        assertEq(created, predicted);
        assertEq(StealthAccount(payable(created)).senderPolicyHash(), sph);
        assertEq(factory.create(sph), created);
    }

    function test_createAndSpendPaysTheRelayer() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        address predicted = factory.predict(sph);
        vm.deal(predicted, 1 ether);
        assertEq(predicted.code.length, 0);
        address relayer = address(0xFEE);
        uint256 before = relayer.balance;
        address account = factory.createAndSpend(
            sph, address(0xBEEF), 0.01 ether, "", relayer, 0.001 ether, EXPIRY, store.currentRoot(), hex"01"
        );
        assertEq(account, predicted);
        assertGt(account.code.length, 0);
        assertEq(relayer.balance - before, 0.001 ether);
        assertEq(address(0xBEEF).balance, 0.01 ether);
    }

    function test_zeroPolicyHashRejected() public {
        vm.expectRevert(StealthAccount.ZeroPolicyHash.selector);
        new StealthAccount(store, verifier, bytes32(0));
    }

    function test_escapeReadsTheRevealedPolicyKey() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount account = new StealthAccount(store, verifier, sph);
        vm.deal(address(account), 1 ether);
        store.set(KEY, NEXT, 0, hex"01");
        account.escape(address(0xBEEF), 1, "", address(0), 0, EXPIRY, KEY, hex"01");
        assertEq(address(0xBEEF).balance, 1);
    }

    function test_expiredSpendRejected() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount account = new StealthAccount(store, verifier, sph);
        vm.deal(address(account), 1 ether);
        vm.warp(50);
        uint256 root = store.currentRoot();
        vm.expectRevert(StealthAccount.Expired.selector);
        account.spend(address(0xBEEF), 1, "", address(0), 0, 49, root, hex"01");
    }

    function test_relayerFeePaid() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount account = new StealthAccount(store, verifier, sph);
        vm.deal(address(account), 1 ether);
        address relayer = address(0xFEE);
        uint256 before = relayer.balance;
        account.spend(address(0xBEEF), 0.01 ether, "", relayer, 0.001 ether, EXPIRY, store.currentRoot(), hex"01");
        assertEq(relayer.balance - before, 0.001 ether);
        assertEq(address(0xBEEF).balance, 0.01 ether);
    }

    function testFuzz_zeroCommitmentAlwaysRejected(bytes32 key) public {
        vm.assume(key != bytes32(0));
        vm.expectRevert(PolicyStore.ZeroCommitment.selector);
        store.set(key, bytes32(0), 0, hex"01");
    }

    function testFuzz_replacedRootExpires(uint8 extra) public {
        uint256 root = store.currentRoot();
        store.set(KEY, NEXT, 0, hex"01");
        vm.roll(vm.getBlockNumber() + store.MAX_ROOT_AGE() + 1 + uint256(extra));
        vm.expectRevert(PolicyStore.StaleRoot.selector);
        store.requireRecentRoot(root);
    }
}
