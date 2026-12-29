// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {PolicyVerifier} from "../contracts/PolicyVerifier.sol";
import {Verifier} from "../contracts/verifier/Groth16Verifier.sol";
import {AccountFactory} from "../contracts/AccountFactory.sol";
import {StealthAccount} from "../contracts/StealthAccount.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

/// @notice Generates a real Groth16 proof and verifies it on chain.
contract ProofSpendTest is Test {
    PolicyStore store;
    PolicyVerifier verifierContract;
    AccountFactory factory;
    StealthAccount account;
    StealthAccount sibling;
    bytes32 policyKey;
    bytes32 verifierId;
    bytes32 secret = bytes32(uint256(0x11) * _repeat());
    bytes[] spendSecrets;
    bytes[] updateSecrets;
    bytes[] guardianSecrets;
    bytes policy;
    uint64 expiry;

    function setUp() public {
        if (!vm.exists("prover/keys/proving.key")) vm.skip(true);
        verifierContract = new PolicyVerifier(new Verifier());
        store = new PolicyStore(verifierContract);
        factory = new AccountFactory(store, verifierContract);
        verifierId = verifierContract.verifierId();
        expiry = uint64(block.timestamp + 1 days);
        _loadKeys();
        policy = _policy();
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        account = StealthAccount(payable(factory.create(_sph(0))));
        sibling = StealthAccount(payable(factory.create(_sph(1))));
        vm.deal(address(account), 1 ether);
        vm.deal(address(sibling), 1 ether);
    }

    function test_realProofSpendsAndRejectsReplaySiblingAndWrongChain() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        bytes memory proof = _proveSpend(address(account), 0, sighashOf(address(account), 0));
        _logVerifyGas(address(account), root, proof);

        // A proof is bound to one account. Check the sibling before this proof is spent.
        vm.expectRevert();
        sibling.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);

        // The same proof cannot authorize a different recipient, because the
        // account recomputes the sighash from the call.
        vm.expectRevert();
        account.spend(address(0xB0B), 0.01 ether, "", address(0), 0, expiry, root, proof);

        uint256 before = address(0xBEEF).balance;
        uint256 gasBefore = gasleft();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);
        emit log_named_uint("private spend gas", gasBefore - gasleft());
        assertEq(address(0xBEEF).balance - before, 0.01 ether);

        vm.expectRevert();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);

        // The sighash binds the chain id. Build a fresh proof on the home chain,
        // then present it after the chain id changes.
        bytes memory fresh = _proveSpend(address(account), 0, sighashOf(address(account), account.nonce()));
        uint256 home = block.chainid;
        vm.chainId(home + 1);
        vm.expectRevert();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, fresh);
        vm.chainId(home);
    }

    function test_escapeProofRejectsAnotherPolicyKey() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        bytes32 sighash = sighashOf(address(account), 0);
        bytes memory proof = _proveEscape(address(account), 0, sighash);
        vm.expectRevert();
        account.escape(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, bytes32(uint256(0xBAD)), proof);
        account.escape(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, policyKey, proof);
        assertEq(address(0xBEEF).balance, 0.01 ether);
    }

    function test_guardianRecoveryNeedsLocationSecret() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        bytes32 next = keccak256("recovered-policy");
        bytes memory proof = _proveUpdate(secret, next, true);
        uint256 before = gasleft();
        store.set(policyKey, next, 0, proof);
        emit log_named_uint("real set insert gas", before - gasleft());
        assertEq(store.policyCommitments(policyKey), next);

        // The same guardian approval cannot be proved without the location secret.
        vm.expectRevert();
        this.proveRecovery(bytes32(uint256(0x99)), next);
    }

    function test_spendSignaturesCannotRecover() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        bytes32 next = keccak256("recovered-policy");
        vm.expectRevert();
        this.proveRecoveryWithSpendKeys(next);
    }

    function proveRecovery(bytes32 wrongSecret, bytes32 next) external returns (bytes memory) {
        return _proveUpdate(wrongSecret, next, true);
    }

    function proveRecoveryWithSpendKeys(bytes32 next) external returns (bytes memory) {
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(store));
        bytes32 sighash = Encoding.updateSighash(
            block.chainid, address(store), policyKey, 0, next
        );
        string memory sigs = _signRole(spendSecrets, sender, sighash, 2);
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(bytes32(0)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(bytes32(0)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":0,"publicPath":1,"isUpdate":1,"recovery":1',
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function _logVerifyGas(address account_, uint256 root, bytes memory proof) internal {
        bytes32 sighash = sighashOf(account_, StealthAccount(payable(account_)).nonce());
        bytes32 sender = Encoding.senderCommitment(block.chainid, account_);
        uint256[17] memory input;
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(bytes32(root));
        (input[6], input[7]) = Encoding.limbs(StealthAccount(payable(account_)).senderPolicyHash());
        (input[12], input[13]) = Encoding.limbs(verifierId);
        input[14] = 1;
        uint256 before = gasleft();
        verifierContract.verify(proof, input);
        emit log_named_uint("groth16 verify gas", before - gasleft());
    }

    function sighashOf(address account_, uint64 nonce) public view returns (bytes32) {
        return Encoding.spendSighash(
            block.chainid, account_, address(0xBEEF), 0.01 ether, keccak256(""), nonce, address(0), 0, expiry
        );
    }

    function _proveUpdate(bytes32 locationSecret, bytes32 next, bool recovery) internal returns (bytes memory) {
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(store));
        bytes32 sighash = Encoding.updateSighash(
            block.chainid, address(store), policyKey, 0, next
        );
        string memory sigs = _signRole(recovery ? guardianSecrets : updateSecrets, sender, sighash, 2);
        string memory req = string.concat(
            '{"secret":"', vm.toString(locationSecret),
            '","salt":"', vm.toString(bytes32(0)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(bytes32(0)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":0,"publicPath":1,"isUpdate":1,"recovery":', recovery ? "1" : "0",
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function _writeSpendRequest(address account_, uint64 index, bytes32 sighash, bytes32 locationSecret) internal returns (string memory) {
        bytes32 salt = Encoding.salt(secret, index);
        bytes32 sender = Encoding.senderCommitment(block.chainid, account_);
        string memory sigs = _signRole(spendSecrets, sender, sighash, 2);
        string memory req = string.concat(
            '{"secret":"', vm.toString(locationSecret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(store.currentRoot())),
            '","senderPolicyHash":"', vm.toString(_sph(index)),
            '","policyKeyPublic":"', vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":0,"isUpdate":0,"recovery":0',
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return req;
    }

    function _proveSpend(address account_, uint64 index, bytes32 sighash) internal returns (bytes memory) {
        return _prove(_writeSpendRequest(account_, index, sighash, secret));
    }

    function _proveEscape(address account_, uint64 index, bytes32 sighash) internal returns (bytes memory) {
        bytes32 salt = Encoding.salt(secret, index);
        bytes32 sender = Encoding.senderCommitment(block.chainid, account_);
        string memory sigs = _signRole(spendSecrets, sender, sighash, 2);
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(_sph(index)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":1,"isUpdate":0,"recovery":0',
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function _prove(string memory req) internal returns (bytes memory) {
        string memory path = string.concat("cache/prove-", vm.toString(keccak256(bytes(req))), ".json");
        vm.writeFile(path, req);
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/prove-ffi.sh";
        cmd[1] = path;
        return vm.parseJsonBytes(string(vm.ffi(cmd)), ".proofHex");
    }

    function _signRole(bytes[] storage keys, bytes32 sender, bytes32 sighash, uint256 used) internal returns (string memory) {
        string memory out = "[";
        for (uint256 i = 0; i < 3; i++) {
            if (i > 0) out = string.concat(out, ",");
            if (i < used) {
                out = string.concat(out, '"', _sign(keys[i], sender, sighash), '"');
            } else {
                out = string.concat(out, '""');
            }
        }
        return string.concat(out, "]");
    }

    function _sign(bytes memory key, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory body = string.concat(
            '{"secret":"', vm.toString(key),
            '","sender":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '"}'
        );
        string memory path = string.concat("cache/sign-", vm.toString(keccak256(bytes(body))), ".json");
        vm.writeFile(path, body);
        string[] memory cmd = new string[](3);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "sign";
        cmd[2] = path;
        return vm.parseJsonString(string(vm.ffi(cmd)), ".signature");
    }

    function _loadKeys() internal {
        // Policy bytes store the three spend keys, then the three update keys,
        // then the three guardian keys. Generate them in that order so the
        // public keys written into the policy match the signing secrets.
        for (uint256 i = 0; i < 3; i++) spendSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) updateSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) guardianSecrets.push(_keygen());
    }

    function _keygen() internal returns (bytes memory) {
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "keygen";
        string memory json = string(vm.ffi(cmd));
        bytes memory secretKey = vm.parseJsonBytes(json, ".secret");
        // Public keys are recovered later from the secret by the policy builder.
        _pubs.push(vm.parseJsonBytes(json, ".public"));
        return secretKey;
    }

    bytes[] _pubs;

    function _policy() internal view returns (bytes memory out) {
        out = new bytes(328);
        out[0] = 0x01;
        out[1] = 0x01;
        out[2] = 0x02;
        out[3] = 0x02;
        out[4] = 0x02;
        out[5] = 0x03;
        out[6] = 0x03;
        out[7] = 0x03;
        for (uint256 i = 0; i < 9; i++) {
            _put(out, 8 + i * 32, _pubs[i]);
        }
        _put32(out, 296, verifierId);
    }

    function _put(bytes memory policy_, uint256 offset, bytes memory key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _put32(bytes memory policy_, uint256 offset, bytes32 key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _sph(uint64 index) internal view returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }

    function _repeat() internal pure returns (uint256) {
        return 0x0101010101010101010101010101010101010101010101010101010101010101;
    }
}
