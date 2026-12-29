package host

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
	"golang.org/x/crypto/sha3"
)

func Keccak(parts ...[]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func PolicyHash(secret [32]byte, policy []byte) [32]byte {
	program := Keccak(policy)
	return Keccak(secret[:], program[:])
}

func Salt(secret [32]byte, index uint64) [32]byte {
	var idx [8]byte
	for i := 0; i < 8; i++ {
		idx[7-i] = byte(index >> (8 * i))
	}
	return Keccak(secret[:], idx[:])
}

func SenderPolicyHash(salt, policyKey [32]byte) [32]byte {
	return Keccak(salt[:], policyKey[:])
}

func Split(word [32]byte) (hi, lo *big.Int) {
	hi = new(big.Int).SetBytes(word[:16])
	lo = new(big.Int).SetBytes(word[16:])
	return
}

func Compress(left, right *big.Int) *big.Int {
	var l, r, out fr.Element
	l.SetBigInt(left)
	r.SetBigInt(right)
	poseidon2.NewCompressor(poseidon2.NewDefaultPermutation()).CompressField(&out, &l, &r)
	return out.BigInt(new(big.Int))
}

func LeafHash(key, next, value [32]byte) *big.Int {
	kh, kl := Split(key)
	nh, nl := Split(next)
	vh, vl := Split(value)
	return Compress(
		Compress(big.NewInt(circuit.LeafTag), Compress(kh, kl)),
		Compress(Compress(nh, nl), Compress(vh, vl)),
	)
}

// Leaf is one node of the indexed policy tree.
type Leaf struct {
	Key   [32]byte
	Next  [32]byte
	Value [32]byte
}

// Opening is a membership or low-leaf non-membership proof.
type Opening struct {
	Index    uint32
	Leaf     Leaf
	Siblings [circuit.TreeDepth]*big.Int
	Root     *big.Int
	LowIndex uint32
}

// Tree is a depth-16 indexed Merkle tree over full 256-bit policy keys.
// Index 0 is the sentinel leaf. A policy that has never been written is absent,
// and a private spend proves non-membership so the default policy stays usable.
type Tree struct {
	leaves []Leaf
	index  map[[32]byte]uint32
	zeros  [circuit.TreeDepth + 1]*big.Int
}

func NewTree() *Tree {
	t := &Tree{
		leaves: []Leaf{{}},
		index:  map[[32]byte]uint32{},
	}
	t.zeros[0] = big.NewInt(0)
	for i := 0; i < circuit.TreeDepth; i++ {
		t.zeros[i+1] = Compress(t.zeros[i], t.zeros[i])
	}
	return t
}

func (t *Tree) Set(policyKey, value [32]byte) error {
	if isZero(policyKey) {
		return fmt.Errorf("policy key zero is reserved")
	}
	if isZero(value) {
		return fmt.Errorf("commitment zero is rejected")
	}
	if idx, ok := t.index[policyKey]; ok {
		t.leaves[idx].Value = value
		return nil
	}
	if len(t.leaves) >= 1<<circuit.TreeDepth {
		return fmt.Errorf("indexed tree is full")
	}
	low := t.lowIndex(policyKey)
	newIndex := uint32(len(t.leaves))
	leaf := Leaf{Key: policyKey, Next: t.leaves[low].Next, Value: value}
	t.leaves[low].Next = policyKey
	t.leaves = append(t.leaves, leaf)
	t.index[policyKey] = newIndex
	return nil
}

func (t *Tree) lowIndex(policyKey [32]byte) uint32 {
	var low uint32
	for i, leaf := range t.leaves {
		if less(leaf.Key, policyKey) && (isZero(leaf.Next) || less(policyKey, leaf.Next)) {
			low = uint32(i)
		}
	}
	return low
}

func (t *Tree) Open(policyKey [32]byte) Opening {
	var idx uint32
	if found, ok := t.index[policyKey]; ok {
		idx = found
	} else {
		idx = t.lowIndex(policyKey)
	}
	return Opening{
		Index:    idx,
		Leaf:     t.leaves[idx],
		Siblings: t.siblings(idx),
		Root:     t.Root(),
		LowIndex: t.lowIndex(policyKey),
	}
}

func (t *Tree) Root() *big.Int {
	nodes := t.levelNodes()
	return nodes[0]
}

func (t *Tree) siblings(index uint32) [circuit.TreeDepth]*big.Int {
	var out [circuit.TreeDepth]*big.Int
	level := t.leafNodes()
	idx := index
	for d := 0; d < circuit.TreeDepth; d++ {
		sib := idx ^ 1
		if n, ok := level[sib]; ok {
			out[d] = new(big.Int).Set(n)
		} else {
			out[d] = new(big.Int).Set(t.zeros[d])
		}
		level = parentLevel(level, t.zeros[d])
		idx >>= 1
	}
	return out
}

func (t *Tree) levelNodes() map[uint32]*big.Int {
	level := t.leafNodes()
	for d := 0; d < circuit.TreeDepth; d++ {
		level = parentLevel(level, t.zeros[d])
	}
	return level
}

func (t *Tree) leafNodes() map[uint32]*big.Int {
	out := map[uint32]*big.Int{}
	for i, leaf := range t.leaves {
		out[uint32(i)] = LeafHash(leaf.Key, leaf.Next, leaf.Value)
	}
	return out
}

func parentLevel(level map[uint32]*big.Int, zero *big.Int) map[uint32]*big.Int {
	next := map[uint32]*big.Int{}
	seen := map[uint32]bool{}
	for idx := range level {
		parent := idx >> 1
		if seen[parent] {
			continue
		}
		seen[parent] = true
		left, okL := level[parent<<1]
		if !okL {
			left = zero
		}
		right, okR := level[parent<<1|1]
		if !okR {
			right = zero
		}
		next[parent] = Compress(left, right)
	}
	return next
}

func less(a, b [32]byte) bool {
	for i := 0; i < 32; i++ {
		if a[i] < b[i] {
			return true
		}
		if a[i] > b[i] {
			return false
		}
	}
	return false
}

func isZero(v [32]byte) bool {
	for _, b := range v {
		if b != 0 {
			return false
		}
	}
	return true
}

func ParseHex32(s string) ([32]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	raw, err := hex.DecodeString(s)
	if err != nil {
		return [32]byte{}, err
	}
	if len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	var out [32]byte
	copy(out[:], raw)
	return out, nil
}

func ParseHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	return hex.DecodeString(s)
}

func U8s(b []byte) []uints.U8 {
	return uints.NewU8Array(b)
}

func Fill32(dst *[32]uints.U8, src [32]byte) {
	arr := uints.NewU8Array(src[:])
	copy(dst[:], arr)
}
