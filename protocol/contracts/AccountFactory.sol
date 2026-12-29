// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {StealthAccount} from "./StealthAccount.sol";
import {PolicyStore} from "./PolicyStore.sol";
import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @notice CREATE2 factory. The address depends only on senderPolicyHash.
/// The policy itself is not an input to deployment.
contract AccountFactory {
    PolicyStore public immutable store;
    IPolicyVerifier public immutable verifier;

    error ZeroPolicyHash();
    error PredictMismatch();

    event AccountCreated(address indexed account, bytes32 indexed senderPolicyHash);

    constructor(PolicyStore store_, IPolicyVerifier verifier_) {
        store = store_;
        verifier = verifier_;
    }

    /// @notice Deploy the account for `senderPolicyHash`, or return it if it already exists.
    function create(bytes32 senderPolicyHash) public returns (address account) {
        if (senderPolicyHash == bytes32(0)) revert ZeroPolicyHash();
        account = predict(senderPolicyHash);
        if (account.code.length == 0) {
            address deployed = address(new StealthAccount{salt: senderPolicyHash}(store, verifier, senderPolicyHash));
            if (deployed != account) revert PredictMismatch();
            emit AccountCreated(account, senderPolicyHash);
        }
    }

    /// @notice Deploy a funded counterfactual account if needed, then spend.
    /// The proof must already bind the predicted address, the fee, and the expiry,
    /// so a relayer can submit this call and be paid in the same transaction.
    function createAndSpend(
        bytes32 senderPolicyHash,
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external returns (address account) {
        account = create(senderPolicyHash);
        StealthAccount(payable(account)).spend(
            recipient, amount, data, feeRecipient, feeAmount, expiry, root, proof
        );
    }

    function predict(bytes32 senderPolicyHash) public view returns (address) {
        bytes32 initHash = keccak256(
            abi.encodePacked(
                type(StealthAccount).creationCode,
                abi.encode(store, verifier, senderPolicyHash)
            )
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), senderPolicyHash, initHash)))));
    }

    function policyHashFor(bytes32 secret, uint64 index, bytes32 policyKey) external pure returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }
}
