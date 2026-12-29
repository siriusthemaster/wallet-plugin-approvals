// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Encoding} from "./libraries/Encoding.sol";
import {Poseidon2Compress} from "./libraries/Poseidon2Compress.sol";

/// @title PolicyStore
/// @notice Application reference for the draft Private Policy Keystore.
/// @dev `policyCommitments` is the first storage variable, so the slot of key A
/// is keccak256(abi.encode(A, uint256(0))), matching the draft.
///
/// The private path uses an indexed Merkle tree over the full policy key.
/// A policy that has never been written is absent from the tree, which keeps
/// the draft default-policy rule: an unset entry means the location key itself
/// is the active commitment.
contract PolicyStore {
    uint256 public constant MAX_ROOT_AGE = 64;
    uint256 public constant TREE_DEPTH = 16;

    struct Leaf {
        bytes32 key;
        bytes32 nextKey;
        bytes32 value;
    }

    mapping(bytes32 => bytes32) public policyCommitments;
    mapping(bytes32 => uint64) public nonces;

    IPolicyVerifier public immutable verifier;

    Leaf[] public leaves;
    mapping(bytes32 => uint32) public leafIndexPlusOne;
    uint32 public nextIndex;
    uint256 public currentRoot;

    mapping(uint256 => bool) public knownRoot;
    mapping(uint256 => uint256) public replacedAt;

    uint256[TREE_DEPTH + 1] private _zeros;
    mapping(uint256 => mapping(uint256 => uint256)) private _nodes;

    error ZeroCommitment();
    error ZeroPolicyKey();
    error DefaultPolicyRestore();
    error BadLowLeaf();
    error TreeFull();
    error StaleRoot();
    error UnknownRoot();

    event PolicySet(bytes32 indexed policyKey, bytes32 newCommitment, uint64 nonce);
    event RootChanged(uint256 indexed root, uint256 blockNumber);

    constructor(IPolicyVerifier verifier_) {
        verifier = verifier_;
        _zeros[0] = 0;
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            _zeros[i + 1] = Poseidon2Compress.compress(_zeros[i], _zeros[i]);
        }
        leaves.push(Leaf({key: bytes32(0), nextKey: bytes32(0), value: bytes32(0)}));
        nextIndex = 1;
        _writeLeaf(0);
        currentRoot = _nodes[TREE_DEPTH][0];
        knownRoot[currentRoot] = true;
        emit RootChanged(currentRoot, block.number);
    }

    /// @notice Replace the policy commitment stored at `policyKey`.
    /// @dev Anyone may submit. The proof must show the policy currently in force
    /// approved this update. The entry cannot return to zero, and it cannot be
    /// set back to the location key, which would restore the default policy.
    /// The sighash is the draft encoding. It has no expiry and no fee.
    /// `lowIndex` is the indexed-tree predecessor and is checked on insertion.
    /// Two inserts that cite the same predecessor cannot both land. The second
    /// reverts with BadLowLeaf and can be retried with the predecessor read again.
    function set(
        bytes32 policyKey,
        bytes32 newCommitment,
        uint32 lowIndex,
        bytes calldata proof
    ) external {
        if (policyKey == bytes32(0)) revert ZeroPolicyKey();
        if (newCommitment == bytes32(0)) revert ZeroCommitment();
        if (newCommitment == policyKey) revert DefaultPolicyRestore();

        _verifyUpdate(policyKey, newCommitment, proof);

        uint64 nonce = nonces[policyKey] + 1;
        policyCommitments[policyKey] = newCommitment;
        nonces[policyKey] = nonce;
        _upsert(policyKey, newCommitment, lowIndex);
        emit PolicySet(policyKey, newCommitment, nonce);
    }

    function _verifyUpdate(
        bytes32 policyKey,
        bytes32 newCommitment,
        bytes calldata proof
    ) internal view {
        bytes32 sighash = Encoding.updateSighash(
            block.chainid,
            address(this),
            policyKey,
            nonces[policyKey],
            newCommitment
        );
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(this));
        bytes32 stored = policyCommitments[policyKey];
        bytes32 verifierId = verifier.verifierId();
        verifier.verify(proof, _publicInputs(sender, sighash, policyKey, stored, verifierId));
    }

    function activeCommitment(bytes32 policyKey) external view returns (bytes32) {
        bytes32 stored = policyCommitments[policyKey];
        return stored == bytes32(0) ? policyKey : stored;
    }

    /// @notice A root is valid while it is current, and for MAX_ROOT_AGE blocks
    /// after it is replaced. No checkpoint transaction is required.
    function requireRecentRoot(uint256 root) external view {
        if (root == currentRoot && root != 0) return;
        if (!knownRoot[root] || root == 0) revert UnknownRoot();
        uint256 replaced = replacedAt[root];
        if (replaced == 0 || block.number < replaced || block.number - replaced > MAX_ROOT_AGE) {
            revert StaleRoot();
        }
    }

    function leafCount() external view returns (uint256) {
        return leaves.length;
    }

    function _upsert(bytes32 policyKey, bytes32 value, uint32 lowIndex) internal {
        uint32 existing = leafIndexPlusOne[policyKey];
        if (existing != 0) {
            uint32 idx = existing - 1;
            leaves[idx].value = value;
            _writeLeaf(idx);
        } else {
            if (nextIndex >= uint32(1 << TREE_DEPTH)) revert TreeFull();
            if (lowIndex >= nextIndex) revert BadLowLeaf();
            Leaf storage low = leaves[lowIndex];
            if (!(low.key < policyKey)) revert BadLowLeaf();
            if (!(low.nextKey == bytes32(0) || policyKey < low.nextKey)) revert BadLowLeaf();
            uint32 idx = nextIndex;
            nextIndex = idx + 1;
            leaves.push(Leaf({key: policyKey, nextKey: low.nextKey, value: value}));
            low.nextKey = policyKey;
            leafIndexPlusOne[policyKey] = idx + 1;
            _writeLeaf(lowIndex);
            _writeLeaf(idx);
        }
        _replaceRoot(_nodes[TREE_DEPTH][0]);
    }

    function _replaceRoot(uint256 newRoot) internal {
        uint256 oldRoot = currentRoot;
        if (newRoot == oldRoot) return;
        replacedAt[oldRoot] = block.number;
        knownRoot[oldRoot] = true;
        currentRoot = newRoot;
        knownRoot[newRoot] = true;
        replacedAt[newRoot] = 0;
        emit RootChanged(newRoot, block.number);
    }

    function _writeLeaf(uint32 index) internal {
        Leaf storage leaf_ = leaves[index];
        uint256 node = Poseidon2Compress.leaf(leaf_.key, leaf_.nextKey, leaf_.value);
        uint256 cursor = index;
        _nodes[0][cursor] = node;
        for (uint256 level = 0; level < TREE_DEPTH; level++) {
            uint256 siblingIdx = cursor ^ 1;
            uint256 sibling = _nodes[level][siblingIdx];
            if (sibling == 0) sibling = _zeros[level];
            uint256 left = cursor & 1 == 0 ? node : sibling;
            uint256 right = cursor & 1 == 0 ? sibling : node;
            node = Poseidon2Compress.compress(left, right);
            cursor >>= 1;
            _nodes[level + 1][cursor] = node;
        }
    }

    function _publicInputs(
        bytes32 sender,
        bytes32 sighash,
        bytes32 policyKeyPublic,
        bytes32 policyHashPublic,
        bytes32 verifierId
    ) internal pure returns (uint256[17] memory input) {
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[8], input[9]) = Encoding.limbs(policyKeyPublic);
        (input[10], input[11]) = Encoding.limbs(policyHashPublic);
        (input[12], input[13]) = Encoding.limbs(verifierId);
        input[15] = 1;
        input[16] = 1;
    }
}
