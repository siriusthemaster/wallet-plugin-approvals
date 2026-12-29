package host

import (
	"testing"

	circuiteddsa "github.com/consensys/gnark/std/signature/eddsa"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
)

func TestPublishedDraftVectors(t *testing.T) {
	var secret, policy [32]byte
	for i := 0; i < 32; i++ {
		secret[i] = 0x11
		policy[i] = 0x22
	}
	// The published vector treats defaultPolicy as an already-computed 32-byte
	// program hash: A = keccak256(secret, defaultPolicy).
	key := Keccak(secret[:], policy[:])
	if hex32(key) != "3e92e0db88d6afea9edc4eedf62fffa4d92bcdfc310dccbe943747fe8302e871" {
		t.Fatalf("policy key %s", hex32(key))
	}
	salt := Salt(secret, 0)
	if hex32(salt) != "59a5b643735e132b874d80ed619eb63aabf593807d5ccdda04d6345b51cb92bb" {
		t.Fatalf("salt %s", hex32(salt))
	}
	sph := SenderPolicyHash(salt, key)
	if hex32(sph) != "8a5bbcfd29a621ad256fdbee7d85a94157d3bd98eb24a8a45ba8dd6e4ec65cbb" {
		t.Fatalf("sender policy hash %s", hex32(sph))
	}
}

func TestTreeProofRecomputesRoot(t *testing.T) {
	tree := NewTree()
	var key, value [32]byte
	key[0] = 0xab
	key[31] = 0xcd
	value[31] = 0x01
	if err := tree.Set(key, value); err != nil {
		t.Fatal(err)
	}
	opening := tree.Open(key)
	node := LeafHash(opening.Leaf.Key, opening.Leaf.Next, opening.Leaf.Value)
	idx := opening.Index
	for level := 0; level < circuit.TreeDepth; level++ {
		bit := (idx >> level) & 1
		if bit == 0 {
			node = Compress(node, opening.Siblings[level])
		} else {
			node = Compress(opening.Siblings[level], node)
		}
	}
	if node.Cmp(opening.Root) != 0 {
		t.Fatalf("recomputed root %s want %s", node, opening.Root)
	}
}

func TestAssignPublicKeyRejectsIdentity(t *testing.T) {
	var compressed [32]byte
	compressed[0] = 1
	var pub circuiteddsa.PublicKey
	if err := AssignPublicKey(&pub, compressed[:]); err == nil {
		t.Fatal("identity public key was accepted")
	}
}

func TestSharedPrefixKeysBothInsert(t *testing.T) {
	tree := NewTree()
	var a, b, value [32]byte
	a[0], a[1], a[2], a[3] = 0x11, 0x22, 0x33, 0x44
	b[0], b[1], b[2], b[3] = 0x11, 0x22, 0x33, 0x44
	a[31] = 0x01
	b[31] = 0x02
	value[31] = 0x09
	if err := tree.Set(a, value); err != nil {
		t.Fatal(err)
	}
	if err := tree.Set(b, value); err != nil {
		t.Fatal(err)
	}
	if tree.Open(a).Leaf.Key != a || tree.Open(b).Leaf.Key != b {
		t.Fatal("shared prefix blocked one of the keys")
	}
}

func hex32(v [32]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range v {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}
