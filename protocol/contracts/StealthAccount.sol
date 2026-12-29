// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {PolicyStore} from "./PolicyStore.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @title StealthAccount
/// @notice Holds funds and a salted commitment to a policy location.
/// @dev The account never stores the policy. A spend is authorized by a proof
/// and by signatures bound to the sighash. The sighash includes a relayer fee
/// and an expiry, so the owner does not have to submit the transaction.
contract StealthAccount {
    PolicyStore public immutable store;
    IPolicyVerifier public immutable verifier;
    bytes32 public immutable senderPolicyHash;

    uint64 public nonce;

    error ZeroPolicyHash();
    error CallFailed();
    error Expired();
    error BadFee();

    event Spent(address indexed recipient, uint256 amount, uint64 nonce, bool escape);

    constructor(PolicyStore store_, IPolicyVerifier verifier_, bytes32 senderPolicyHash_) {
        if (senderPolicyHash_ == bytes32(0)) revert ZeroPolicyHash();
        store = store_;
        verifier = verifier_;
        senderPolicyHash = senderPolicyHash_;
    }

    receive() external payable {}

    /// @notice Private spend. `root` must be the current root or a root replaced
    /// at most MAX_ROOT_AGE blocks ago.
    function spend(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external {
        store.requireRecentRoot(root);
        _authorize(
            recipient,
            amount,
            data,
            feeRecipient,
            feeAmount,
            expiry,
            bytes32(root),
            proof,
            false,
            bytes32(0),
            bytes32(0)
        );
        emit Spent(recipient, amount, nonce - 1, false);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    /// @notice Public escape hatch from the draft. The caller reveals the policy key.
    /// Salt stays inside the proof. The circuit checks keccak256(salt, policyKey)
    /// against senderPolicyHash. The account reads the current store entry.
    function escape(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        bytes32 policyKey,
        bytes calldata proof
    ) external {
        bytes32 stored = store.policyCommitments(policyKey);
        _authorize(
            recipient,
            amount,
            data,
            feeRecipient,
            feeAmount,
            expiry,
            bytes32(0),
            proof,
            true,
            policyKey,
            stored
        );
        emit Spent(recipient, amount, nonce - 1, true);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    function _authorize(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        bytes32 root,
        bytes calldata proof,
        bool publicPath,
        bytes32 policyKey,
        bytes32 stored
    ) internal {
        if (block.timestamp > expiry) revert Expired();
        if (feeAmount != 0 && feeRecipient == address(0)) revert BadFee();
        bytes32 sighash = Encoding.spendSighash(
            block.chainid,
            address(this),
            recipient,
            amount,
            keccak256(data),
            nonce,
            feeRecipient,
            feeAmount,
            expiry
        );
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(this));
        uint256[17] memory input;
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(root);
        (input[6], input[7]) = Encoding.limbs(senderPolicyHash);
        if (publicPath) {
            (input[8], input[9]) = Encoding.limbs(policyKey);
            (input[10], input[11]) = Encoding.limbs(stored);
        }
        (input[12], input[13]) = Encoding.limbs(verifier.verifierId());
        input[14] = 1;
        input[15] = publicPath ? 1 : 0;
        input[16] = 0;
        verifier.verify(proof, input);
        nonce += 1;
    }

    function _pay(address recipient, uint256 amount, bytes calldata data) internal {
        (bool ok,) = recipient.call{value: amount}(data);
        if (!ok) revert CallFailed();
    }

    function _payFee(address feeRecipient, uint256 feeAmount) internal {
        if (feeAmount == 0) return;
        (bool ok,) = feeRecipient.call{value: feeAmount}("");
        if (!ok) revert CallFailed();
    }
}
