// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Encodings pinned to draft ERC commit b17f7a06bac755084d5754d37ee1e22674d8dd0a.
/// The spend sighash adds a relayer fee and an expiry. The update sighash is
/// the draft encoding.
library Encoding {
    function policyKey(bytes32 secret, bytes32 programHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, programHash));
    }

    function salt(bytes32 secret, uint64 index) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, bytes8(index)));
    }

    function senderPolicyHash(bytes32 salt_, bytes32 policyKey_) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(salt_, policyKey_));
    }

    function senderCommitment(uint256 chainId, bytes32 accountOrNote) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), accountOrNote));
    }

    function senderCommitment(uint256 chainId, address account) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), account));
    }

    /// @notice Draft update sighash, used by `PolicyStore.set`.
    function updateSighash(
        uint256 chainId,
        address store,
        bytes32 policyKey_,
        uint64 nonce,
        bytes32 newCommitment
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), store, policyKey_, bytes8(nonce), newCommitment));
    }

    function spendSighash(
        uint256 chainId,
        address account,
        address recipient,
        uint256 amount,
        bytes32 calldataHash,
        uint64 nonce,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_SPEND_V2"),
            bytes8(uint64(chainId)),
            account,
            recipient,
            amount,
            calldataHash,
            bytes8(nonce),
            feeRecipient,
            feeAmount,
            bytes8(expiry)
        ));
    }

    /// @notice Sighash for the note-pool stand-in. The domain differs from a
    /// stealth-account spend so an approval for one protocol cannot authorize
    /// the other. The stand-in reveals the note opening at spend time.
    function noteSpendSighash(
        uint256 chainId,
        address pool,
        bytes32 commitment,
        bytes32 nullifier,
        address recipient,
        uint256 amount,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("NOTE_SPEND_V1"),
            bytes8(uint64(chainId)),
            pool,
            commitment,
            nullifier,
            recipient,
            amount,
            feeRecipient,
            feeAmount,
            bytes8(expiry)
        ));
    }

    function limbs(bytes32 word) internal pure returns (uint256 hi, uint256 lo) {
        hi = uint256(word) >> 128;
        lo = uint256(word) & type(uint128).max;
    }
}
