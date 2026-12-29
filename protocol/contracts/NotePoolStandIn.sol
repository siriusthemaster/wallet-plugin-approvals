// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {PolicyStore} from "./PolicyStore.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @title NotePoolStandIn
/// @notice Minimal note pool used only to exercise the wallet approval path.
/// @dev This is not a private pool. A deposit stores a hash commitment. A spend
/// reveals the note secret, so the spent note becomes public. There is no
/// membership proof that hides which deposit was consumed. Authorization of the
/// spend is a real Groth16 policy proof, the same verifier used by stealth
/// accounts. The policy proof is the part this prototype is measuring.
contract NotePoolStandIn {
    PolicyStore public immutable store;
    IPolicyVerifier public immutable verifier;

    struct Note {
        uint256 amount;
        bytes32 senderPolicyHash;
        bool exists;
    }

    mapping(bytes32 => Note) public notes;
    mapping(bytes32 => bool) public spent;

    error ZeroCommitment();
    error ZeroPolicyHash();
    error NoteExists();
    error UnknownNote();
    error AlreadySpent();
    error BadOpening();
    error AmountMismatch();
    error Expired();
    error BadFee();
    error CallFailed();

    event Deposited(bytes32 indexed commitment, uint256 amount, bytes32 senderPolicyHash);
    event Spent(bytes32 indexed nullifier, address indexed recipient, uint256 amount);

    constructor(PolicyStore store_, IPolicyVerifier verifier_) {
        store = store_;
        verifier = verifier_;
    }

    /// @notice Record a hash commitment and lock `msg.value` against it.
    function deposit(bytes32 commitment, bytes32 senderPolicyHash) external payable {
        if (commitment == bytes32(0)) revert ZeroCommitment();
        if (senderPolicyHash == bytes32(0)) revert ZeroPolicyHash();
        if (notes[commitment].exists) revert NoteExists();
        if (msg.value == 0) revert AmountMismatch();
        notes[commitment] = Note({amount: msg.value, senderPolicyHash: senderPolicyHash, exists: true});
        emit Deposited(commitment, msg.value, senderPolicyHash);
    }

    /// @notice Spend one note. `noteSecret` opens the commitment. The policy
    /// proof must authorize the sighash this function recomputes.
    function spend(
        bytes32 noteSecret,
        bytes32 senderPolicyHash,
        bytes32 nullifier,
        address recipient,
        uint256 amount,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external {
        if (block.timestamp > expiry) revert Expired();
        if (feeAmount != 0 && feeRecipient == address(0)) revert BadFee();
        if (amount == 0) revert AmountMismatch();

        // The note amount is the recipient payout plus the relayer fee. Paying
        // the fee from the pool balance would spend other notes.
        uint256 locked = amount + feeAmount;
        bytes32 commitment = noteCommitment(noteSecret, locked, senderPolicyHash);
        Note memory note = notes[commitment];
        if (!note.exists) revert UnknownNote();
        if (note.amount != locked || note.senderPolicyHash != senderPolicyHash) revert BadOpening();
        if (nullifier != noteNullifier(noteSecret)) revert BadOpening();
        if (spent[nullifier]) revert AlreadySpent();

        store.requireRecentRoot(root);

        bytes32 sighash = Encoding.noteSpendSighash(
            block.chainid,
            address(this),
            commitment,
            nullifier,
            recipient,
            amount,
            feeRecipient,
            feeAmount,
            expiry
        );
        bytes32 sender = Encoding.senderCommitment(block.chainid, commitment);
        uint256[17] memory input;
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(bytes32(root));
        (input[6], input[7]) = Encoding.limbs(senderPolicyHash);
        (input[12], input[13]) = Encoding.limbs(verifier.verifierId());
        input[14] = 1;
        verifier.verify(proof, input);

        spent[nullifier] = true;
        emit Spent(nullifier, recipient, amount);
        _pay(recipient, amount);
        _payFee(feeRecipient, feeAmount);
    }

    function noteCommitment(bytes32 noteSecret, uint256 amount, bytes32 senderPolicyHash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(noteSecret, amount, senderPolicyHash));
    }

    function noteNullifier(bytes32 noteSecret) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32("NOTE_NULL_V1"), noteSecret));
    }

    function _pay(address recipient, uint256 amount) internal {
        (bool ok,) = recipient.call{value: amount}("");
        if (!ok) revert CallFailed();
    }

    function _payFee(address feeRecipient, uint256 feeAmount) internal {
        if (feeAmount == 0) return;
        (bool ok,) = feeRecipient.call{value: feeAmount}("");
        if (!ok) revert CallFailed();
    }
}
