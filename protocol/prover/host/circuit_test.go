package host

import (
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/test"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
)

func TestCircuitAcceptsIndependentSignaturesAndRejectsReuse(t *testing.T) {
	assignment, sender, sighash := validAssignment(t)
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("valid assignment rejected: %v", err)
	}

	reused := *assignment
	var other [32]byte
	other[31] = 9
	// Keep the signatures, change the public sighash. The signed message changes,
	// so the reused signatures must not satisfy the circuit.
	hi, lo := Split(other)
	reused.SighashHi = hi
	reused.SighashLo = lo
	if err := test.IsSolved(&circuit.Circuit{}, &reused, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("signatures for one sighash were accepted for another")
	}
	_ = sender
	_ = sighash
}

func TestCircuitRejectsMixedOrderPolicyKey(t *testing.T) {
	w := buildWitness(t)
	c := w.circuit
	// Spend key 2 is in the policy and is not required by the threshold.
	// A torsion shift keeps the point on the curve and changes its encoding.
	mixed := mixedOrderEncoding(t, policyKeyBytes(c, 2))
	copy(c.Policy[72:104], U8s(mixed))
	c.PolicyPub[2].Assign(tedwards.BLS12_381, mixed)
	rebindSpend(t, w)
	err := test.IsSolved(&circuit.Circuit{}, c, ecc.BLS12_381.ScalarField())
	if err == nil {
		t.Fatal("mixed-order policy key was accepted")
	}
	if !strings.Contains(err.Error(), "rejectMixedOrderKeys") {
		t.Fatalf("mixed-order key failed outside the subgroup check: %v", err)
	}
}

func TestRebindSpendStillSolves(t *testing.T) {
	w := buildWitness(t)
	rebindSpend(t, w)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("rebound witness rejected: %v", err)
	}
}

func TestCircuitRejectsDuplicatePolicyKeys(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	// Copy spend key 0 onto spend key 1 and mark both counts unchanged.
	copy(assignment.Policy[40:72], assignment.Policy[8:40])
	assignment.PolicyPub[1] = assignment.PolicyPub[0]
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("duplicate policy key was accepted")
	}
}

func TestCircuitRejectsWrongLocationSecret(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	var bad [32]byte
	bad[0] = 0x42
	Fill32(&assignment.Secret, bad)
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("spend without the location secret was accepted")
	}
}

func TestCircuitGuardianRecoveryWithoutOwnerSigningKeys(t *testing.T) {
	w := recoveryWitness(t, true)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("guardian recovery rejected: %v", err)
	}
}

func TestCircuitRejectsSpendSignaturesOnRecovery(t *testing.T) {
	w := recoveryWitness(t, false)
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("recovery accepted spend-key signatures")
	}
}

func TestCircuitRejectsRecoverySignaturesOnAnotherSighash(t *testing.T) {
	w := recoveryWitness(t, true)
	var other [32]byte
	other[31] = 4
	hi, lo := Split(other)
	w.circuit.SighashHi = hi
	w.circuit.SighashLo = lo
	if err := test.IsSolved(&circuit.Circuit{}, w.circuit, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("recovery accepted signatures for another sighash")
	}
}

func TestCircuitRejectsWrongVerifierID(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	assignment.VerifierIDLo = 99
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("wrong verifier identifier was accepted")
	}
}

func TestCircuitRejectsThresholdShortfall(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	assignment.AuthUsed[1] = 0
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("spend below the threshold was accepted")
	}
}

func TestCircuitRejectsPublicRootOnPublicPath(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	assignment.PublicPath = 1
	assignment.IsUpdate = 0
	assignment.SenderPolicyPresent = 1
	assignment.RootLo = 1
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("public path accepted a nonzero root")
	}
}

func TestCircuitRejectsWrongLowLeaf(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	// Claim the opened leaf is the policy key while the store entry is unset.
	// Non-membership requires a strict predecessor.
	copy(assignment.LeafKey[:], assignment.PolicyKey[:])
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("non-membership accepted a leaf equal to the policy key")
	}
}

func TestCircuitRejectsInvalidFlagCombinations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*circuit.Circuit)
	}{
		{"update with sender hash present", func(c *circuit.Circuit) {
			c.IsUpdate = 1
			c.SenderPolicyPresent = 1
		}},
		{"spend with sender hash absent", func(c *circuit.Circuit) {
			c.IsUpdate = 0
			c.SenderPolicyPresent = 0
			c.SenderPolicyHashHi = 0
			c.SenderPolicyHashLo = 0
		}},
		{"update on the private path", func(c *circuit.Circuit) {
			c.IsUpdate = 1
			c.SenderPolicyPresent = 0
			c.SenderPolicyHashHi = 0
			c.SenderPolicyHashLo = 0
			c.PublicPath = 0
		}},
		{"recovery on a spend", func(c *circuit.Circuit) {
			c.Recovery = 1
			c.IsUpdate = 0
		}},
		{"absent sender hash with nonzero limbs", func(c *circuit.Circuit) {
			c.SenderPolicyPresent = 0
			c.IsUpdate = 1
			c.PublicPath = 1
			c.RootHi = 0
			c.RootLo = 0
			c.SenderPolicyHashLo = 1
		}},
		{"private path with a public policy key", func(c *circuit.Circuit) {
			c.PublicPath = 0
			c.PolicyKeyPublicLo = 1
		}},
		{"approval slot outside the active count", func(c *circuit.Circuit) {
			c.AuthUsed[2] = 1
		}},
	}
	for _, tc := range cases {
		assignment, _, _ := validAssignment(t)
		tc.mutate(assignment)
		if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
			t.Fatalf("%s was accepted", tc.name)
		}
	}
}

func TestCircuitRejectsMismatchedSenderHash(t *testing.T) {
	assignment, _, _ := validAssignment(t)
	assignment.SenderPolicyHashLo = 1
	if err := test.IsSolved(&circuit.Circuit{}, assignment, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("sender policy hash that does not open was accepted")
	}
}

type testWitness struct {
	circuit   *circuit.Circuit
	keys      [][]byte
	sender    [32]byte
	sighash   [32]byte
	policyKey [32]byte
}

func validAssignment(t *testing.T) (*circuit.Circuit, [32]byte, [32]byte) {
	t.Helper()
	w := buildWitness(t)
	return w.circuit, w.sender, w.sighash
}

func buildWitness(t *testing.T) testWitness {
	t.Helper()
	keys := make([][]byte, 0, 9)
	pubs := make([][32]byte, 0, 9)
	for i := 0; i < 9; i++ {
		priv, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, priv.Bytes())
		pubs = append(pubs, PublicKeyBytes(priv))
	}
	var verifier [32]byte
	verifier[31] = 7
	policy := make([]byte, circuit.PolicyBytes)
	policy[0] = 1
	policy[1] = 1
	policy[2] = 2
	policy[3] = 2
	policy[4] = 2
	policy[5] = 3
	policy[6] = 3
	policy[7] = 3
	for i := 0; i < 9; i++ {
		copy(policy[8+i*32:], pubs[i][:])
	}
	copy(policy[296:], verifier[:])

	var secret [32]byte
	secret[0] = 0x11
	policyKey := PolicyHash(secret, policy)
	salt := Salt(secret, 0)
	sph := SenderPolicyHash(salt, policyKey)
	var sender, sighash [32]byte
	sender[31] = 1
	sighash[31] = 2

	tree := NewTree()
	opening := tree.Open(policyKey)

	c := &circuit.Circuit{}
	Fill32(&c.Secret, secret)
	Fill32(&c.Salt, salt)
	Fill32(&c.PolicyKey, policyKey)
	Fill32(&c.Stored, [32]byte{})
	copy(c.Policy[:], U8s(policy))
	assignLimbs(c, sender, sighash, [32]byte{}, sph, [32]byte{}, [32]byte{}, verifier)
	c.SenderPolicyPresent = 1
	c.PublicPath = 0
	c.IsUpdate = 0
	c.Recovery = 0

	dummyPub, dummySig, err := DummyMaterial(sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if err := AssignPublicKey(&c.PolicyPub[i], pubs[i][:]); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		c.DummyPub[i] = dummyPub
		c.DummySig[i] = dummySig
		if i < 2 {
			var privRaw = keys[i]
			sig := signRaw(t, privRaw, sender, sighash)
			if err := AssignSignature(&c.AuthSig[i], sig); err != nil {
				t.Fatal(err)
			}
			c.AuthUsed[i] = 1
		} else {
			c.AuthSig[i] = dummySig
			c.AuthUsed[i] = 0
		}
	}
	c.LeafIndex = opening.Index
	Fill32(&c.LeafKey, opening.Leaf.Key)
	Fill32(&c.LeafNext, opening.Leaf.Next)
	Fill32(&c.LeafValue, opening.Leaf.Value)
	for i := 0; i < circuit.TreeDepth; i++ {
		c.Siblings[i] = opening.Siblings[i]
	}
	return testWitness{circuit: c, keys: keys, sender: sender, sighash: sighash, policyKey: policyKey}
}

func signRaw(t *testing.T, secret []byte, sender, sighash [32]byte) []byte {
	t.Helper()
	priv, err := parsePriv(secret)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(priv, sender, sighash)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func assignLimbs(c *circuit.Circuit, sender, sighash, root, sph, key, stored, verifier [32]byte) {
	set := func(hi, lo *frontend.Variable, word [32]byte) {
		h, l := Split(word)
		*hi = h
		*lo = l
	}
	set(&c.SenderCommitmentHi, &c.SenderCommitmentLo, sender)
	set(&c.SighashHi, &c.SighashLo, sighash)
	set(&c.RootHi, &c.RootLo, rootWord(root, c))
	set(&c.SenderPolicyHashHi, &c.SenderPolicyHashLo, sph)
	set(&c.PolicyKeyPublicHi, &c.PolicyKeyPublicLo, key)
	set(&c.PolicyHashPublicHi, &c.PolicyHashPublicLo, stored)
	set(&c.VerifierIDHi, &c.VerifierIDLo, verifier)
}

// recoveryWitness builds an update approved by guardians.
// guardianKeys selects the guardian secrets. When it is false, the same
// slots are signed with the spend secrets, which must not authorize recovery.
// Spend and update signing keys are otherwise unused.
func recoveryWitness(t *testing.T, guardianKeys bool) testWitness {
	t.Helper()
	w := buildWitness(t)
	c := w.circuit
	c.SenderPolicyPresent = 0
	c.PublicPath = 1
	c.IsUpdate = 1
	c.Recovery = 1
	c.SenderPolicyHashHi = 0
	c.SenderPolicyHashLo = 0
	c.RootHi = 0
	c.RootLo = 0
	hi, lo := Split(w.policyKey)
	c.PolicyKeyPublicHi = hi
	c.PolicyKeyPublicLo = lo
	c.PolicyHashPublicHi = 0
	c.PolicyHashPublicLo = 0
	base := 0
	if guardianKeys {
		base = 6
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		c.AuthUsed[i] = 0
		c.AuthSig[i] = c.DummySig[i]
	}
	for i := 0; i < 2; i++ {
		sig := signRaw(t, w.keys[base+i], w.sender, w.sighash)
		if err := AssignSignature(&c.AuthSig[i], sig); err != nil {
			t.Fatal(err)
		}
		c.AuthUsed[i] = 1
	}
	return w
}

func policyKeyBytes(c *circuit.Circuit, slot int) []byte {
	off := 8 + slot*32
	return u8bytes(c.Policy[off : off+32])
}

func u8bytes(in []uints.U8) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b.Val.(uint8)
	}
	return out
}

func mixedOrderEncoding(t *testing.T, compressed []byte) []byte {
	t.Helper()
	var point twistededwards.PointAffine
	if _, err := point.SetBytes(compressed); err != nil {
		t.Fatal(err)
	}
	var torsion twistededwards.PointAffine
	torsion.X.SetZero()
	torsion.Y.SetOne()
	torsion.Y.Neg(&torsion.Y)
	point.Add(&point, &torsion)
	if point.IsInSubGroup() {
		t.Fatal("torsion shift stayed in the subgroup")
	}
	encoded := point.Bytes()
	return encoded[:]
}

// rebindSpend recomputes the location key, sender hash, and tree opening after
// the policy bytes change. Signatures stay valid because they bind the sender
// commitment and the sighash, not the policy bytes.
func rebindSpend(t *testing.T, w testWitness) {
	t.Helper()
	policy := u8bytes(w.circuit.Policy[:])
	var secret [32]byte
	secret[0] = 0x11
	policyKey := PolicyHash(secret, policy)
	salt := Salt(secret, 0)
	sph := SenderPolicyHash(salt, policyKey)
	Fill32(&w.circuit.PolicyKey, policyKey)
	Fill32(&w.circuit.Salt, salt)
	opening := NewTree().Open(policyKey)
	w.circuit.LeafIndex = opening.Index
	Fill32(&w.circuit.LeafKey, opening.Leaf.Key)
	Fill32(&w.circuit.LeafNext, opening.Leaf.Next)
	Fill32(&w.circuit.LeafValue, opening.Leaf.Value)
	for i := 0; i < circuit.TreeDepth; i++ {
		w.circuit.Siblings[i] = opening.Siblings[i]
	}
	hi, lo := Split(sph)
	w.circuit.SenderPolicyHashHi = hi
	w.circuit.SenderPolicyHashLo = lo
	root := [32]byte{}
	opening.Root.FillBytes(root[:])
	rh, rl := Split(root)
	w.circuit.RootHi = rh
	w.circuit.RootLo = rl
	w.policyKey = policyKey
}

func rootWord(root [32]byte, c *circuit.Circuit) [32]byte {
	tree := NewTree()
	var key [32]byte
	// The caller fills PolicyKey before this helper only in validAssignment,
	// which passes a zero root and expects the private path. Recompute it.
	for i := 0; i < 32; i++ {
		key[i] = byte(0)
	}
	_ = tree
	_ = key
	_ = root
	_ = c
	openingRoot := NewTree().Root()
	var out [32]byte
	openingRoot.FillBytes(out[:])
	return out
}
