// Package circuit defines the private policy keystore statement.
//
// The statement follows draft ERC Private Policy Keystore at commit
// b17f7a06bac755084d5754d37ee1e22674d8dd0a, with the documented choices in
// protocol/docs/PARAMETERS.md.
package circuit

import (
	"math/big"

	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/signature/eddsa"
)

const (
	MaxKeys     = 3
	PolicyBytes = 328
	TreeDepth   = 16
	RoleCount   = 3
)

// HalfScalar is (r-1)/2 for the BLS12-381 scalar field.
// A compressed Edwards key sets the high bit when X is strictly above this value.
var HalfScalar, _ = new(big.Int).SetString("39f6d3a994cebea4199cec0404d0ec02a9ded2017fff2dff7fffffff80000000", 16)

// MessageDomain separates this signature scheme from other MiMC messages.
// ASCII "PPK_EDDSA_V1" interpreted as an integer.
var MessageDomain, _ = new(big.Int).SetString("50504b5f45444453415f5631", 16)

// LeafTag domain-separates an indexed-tree leaf from an internal node.
const LeafTag = 3

// Circuit is the Groth16 statement verified on chain.
//
// Public inputs are 128-bit limbs so every value sits inside the BLS12-381
// scalar field. The calling contract recomputes these limbs. The sender does
// not get to choose them.
//
// Approval is an EdDSA signature over a MiMC digest of the sender commitment
// and the sighash. The prover receives signatures. It does not receive signing
// keys.
type Circuit struct {
	SenderCommitmentHi  frontend.Variable `gnark:",public"`
	SenderCommitmentLo  frontend.Variable `gnark:",public"`
	SighashHi           frontend.Variable `gnark:",public"`
	SighashLo           frontend.Variable `gnark:",public"`
	RootHi              frontend.Variable `gnark:",public"`
	RootLo              frontend.Variable `gnark:",public"`
	SenderPolicyHashHi  frontend.Variable `gnark:",public"`
	SenderPolicyHashLo  frontend.Variable `gnark:",public"`
	PolicyKeyPublicHi   frontend.Variable `gnark:",public"`
	PolicyKeyPublicLo   frontend.Variable `gnark:",public"`
	PolicyHashPublicHi  frontend.Variable `gnark:",public"`
	PolicyHashPublicLo  frontend.Variable `gnark:",public"`
	VerifierIDHi        frontend.Variable `gnark:",public"`
	VerifierIDLo        frontend.Variable `gnark:",public"`
	SenderPolicyPresent frontend.Variable `gnark:",public"`
	PublicPath          frontend.Variable `gnark:",public"`
	IsUpdate            frontend.Variable `gnark:",public"`

	Secret    [32]uints.U8
	Salt      [32]uints.U8
	PolicyKey [32]uints.U8
	Policy    [PolicyBytes]uints.U8
	Stored    [32]uints.U8

	// One approval slot per key of the active role. Slot i is policy key i.
	AuthSig  [MaxKeys]eddsa.Signature
	AuthUsed [MaxKeys]frontend.Variable

	// Points matching the compressed keys in the policy, in spend, update,
	// guardian order.
	PolicyPub [RoleCount * MaxKeys]eddsa.PublicKey

	// On-curve stand-ins for policy slots that are outside the active count.
	DummyPub [MaxKeys]eddsa.PublicKey
	DummySig [MaxKeys]eddsa.Signature

	Recovery frontend.Variable

	// Indexed-tree opening. LeafIndex selects the membership leaf or the low
	// leaf used for non-membership.
	LeafIndex frontend.Variable
	LeafKey   [32]uints.U8
	LeafNext  [32]uints.U8
	LeafValue [32]uints.U8
	Siblings  [TreeDepth]frontend.Variable
}

func (c *Circuit) Define(api frontend.API) error {
	bapi, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	perm, err := poseidon2.NewPoseidon2(api)
	if err != nil {
		return err
	}
	curve, err := twistededwards.NewEdCurve(api, tedwards.BLS12_381)
	if err != nil {
		return err
	}

	api.AssertIsBoolean(c.SenderPolicyPresent)
	api.AssertIsBoolean(c.PublicPath)
	api.AssertIsBoolean(c.IsUpdate)
	api.AssertIsBoolean(c.Recovery)
	api.AssertIsEqual(c.IsUpdate, api.Sub(1, c.SenderPolicyPresent))

	for _, limb := range []frontend.Variable{
		c.SenderCommitmentHi, c.SenderCommitmentLo,
		c.SighashHi, c.SighashLo,
		c.RootHi, c.RootLo,
		c.SenderPolicyHashHi, c.SenderPolicyHashLo,
		c.PolicyKeyPublicHi, c.PolicyKeyPublicLo,
		c.PolicyHashPublicHi, c.PolicyHashPublicLo,
		c.VerifierIDHi, c.VerifierIDLo,
	} {
		api.ToBinary(limb, 128)
	}

	for i := 0; i < 32; i++ {
		_ = bapi.Value(c.Secret[i])
		_ = bapi.Value(c.Salt[i])
		_ = bapi.Value(c.PolicyKey[i])
		_ = bapi.Value(c.Stored[i])
		_ = bapi.Value(c.LeafKey[i])
		_ = bapi.Value(c.LeafNext[i])
		_ = bapi.Value(c.LeafValue[i])
	}
	for i := 0; i < PolicyBytes; i++ {
		_ = bapi.Value(c.Policy[i])
	}

	programHash, err := keccak(api, c.Policy[:])
	if err != nil {
		return err
	}
	commitment, err := keccak(api, concat(c.Secret[:], programHash))
	if err != nil {
		return err
	}

	storedZero := isZero(api, bapi, c.Stored[:])
	expected := selectBytes(bapi, storedZero, c.PolicyKey[:], c.Stored[:])
	assertBytesEq(bapi, expected, commitment)

	// The location key is a keccak output. Zero is reserved for the tree sentinel.
	api.AssertIsEqual(isZero(api, bapi, c.PolicyKey[:]), 0)

	opened, err := keccak(api, concat(c.Salt[:], c.PolicyKey[:]))
	if err != nil {
		return err
	}
	senderHi, senderLo := limbsOf(api, bapi, opened)
	api.AssertIsEqual(c.SenderPolicyHashHi, api.Mul(c.SenderPolicyPresent, senderHi))
	api.AssertIsEqual(c.SenderPolicyHashLo, api.Mul(c.SenderPolicyPresent, senderLo))

	keyHi, keyLo := limbsOf(api, bapi, c.PolicyKey[:])
	storedHi, storedLo := limbsOf(api, bapi, c.Stored[:])
	api.AssertIsEqual(c.PolicyKeyPublicHi, api.Mul(c.PublicPath, keyHi))
	api.AssertIsEqual(c.PolicyKeyPublicLo, api.Mul(c.PublicPath, keyLo))
	api.AssertIsEqual(c.PolicyHashPublicHi, api.Mul(c.PublicPath, storedHi))
	api.AssertIsEqual(c.PolicyHashPublicLo, api.Mul(c.PublicPath, storedLo))

	// The draft checks updates against the current store entry, so an update
	// always takes the public path. A public path publishes no tree root.
	api.AssertIsEqual(api.Mul(c.IsUpdate, api.Sub(1, c.PublicPath)), 0)
	api.AssertIsEqual(api.Mul(c.PublicPath, c.RootHi), 0)
	api.AssertIsEqual(api.Mul(c.PublicPath, c.RootLo), 0)

	priv := api.Sub(1, c.PublicPath)
	computedRoot := c.indexedRoot(api, bapi, perm, storedZero)
	root := api.Add(api.Mul(c.RootHi, new(big.Int).Lsh(big.NewInt(1), 128)), c.RootLo)
	api.AssertIsEqual(api.Mul(priv, api.Sub(computedRoot, root)), 0)

	api.AssertIsEqual(bapi.Value(c.Policy[0]), 1)
	kind := bapi.Value(c.Policy[1])
	api.AssertIsBoolean(kind)
	spendT := bapi.Value(c.Policy[2])
	updateT := bapi.Value(c.Policy[3])
	guardT := bapi.Value(c.Policy[4])
	spendN := bapi.Value(c.Policy[5])
	updateN := bapi.Value(c.Policy[6])
	guardN := bapi.Value(c.Policy[7])
	for _, n := range []frontend.Variable{spendN, updateN, guardN, spendT, updateT, guardT} {
		api.ToBinary(n, 8)
	}
	api.AssertIsLessOrEqual(spendN, MaxKeys)
	api.AssertIsLessOrEqual(updateN, MaxKeys)
	api.AssertIsLessOrEqual(guardN, MaxKeys)
	api.AssertIsLessOrEqual(1, spendT)
	api.AssertIsLessOrEqual(spendT, spendN)
	api.AssertIsLessOrEqual(1, updateT)
	api.AssertIsLessOrEqual(updateT, updateN)

	api.AssertIsEqual(api.Mul(kind, api.IsZero(guardN)), 0)
	api.AssertIsEqual(api.Mul(kind, api.IsZero(guardT)), 0)
	api.AssertIsEqual(api.Mul(kind, cmp.IsLess(api, guardN, guardT)), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, kind), guardN), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, kind), guardT), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, kind), c.Recovery), 0)
	api.AssertIsEqual(api.Mul(c.Recovery, api.Sub(1, c.IsUpdate)), 0)

	vidHi, vidLo := limbsOf(api, bapi, c.Policy[296:328])
	api.AssertIsEqual(c.VerifierIDHi, vidHi)
	api.AssertIsEqual(c.VerifierIDLo, vidLo)

	counts := [RoleCount]frontend.Variable{spendN, updateN, guardN}
	if err := c.bindPolicyKeys(api, bapi, curve, counts); err != nil {
		return err
	}
	c.rejectDuplicateKeys(api, bapi, counts)
	c.rejectMixedOrderKeys(api, curve)

	msg, err := signedMessage(api, c.SenderCommitmentHi, c.SenderCommitmentLo, c.SighashHi, c.SighashLo)
	if err != nil {
		return err
	}

	useGuard := c.Recovery
	useUpdate := api.Mul(c.IsUpdate, api.Sub(1, c.Recovery))
	threshold := api.Select(useGuard, guardT, api.Select(useUpdate, updateT, spendT))
	count := api.Select(useGuard, guardN, api.Select(useUpdate, updateN, spendN))
	role := api.Select(useGuard, 2, api.Select(useUpdate, 1, 0))

	var approved frontend.Variable = 0
	for i := 0; i < MaxKeys; i++ {
		api.AssertIsBoolean(c.AuthUsed[i])
		inRange := cmp.IsLess(api, i, count)
		api.AssertIsEqual(api.Mul(c.AuthUsed[i], api.Sub(1, inRange)), 0)

		pub := c.roleKey(api, role, i)
		sig := c.AuthSig[i]
		// Slots outside the active count are not policy keys. Verify a stand-in
		// point so the signature gadget still sees on-curve inputs.
		pub = selectPub(api, inRange, pub, c.DummyPub[i])
		sig = selectSig(api, inRange, sig, c.DummySig[i])

		h, err := mimc.NewMiMC(api)
		if err != nil {
			return err
		}
		ok, err := eddsa.IsValid(curve, sig, msg, pub, &h)
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Mul(c.AuthUsed[i], api.Sub(1, ok)), 0)
		approved = api.Add(approved, c.AuthUsed[i])
	}
	api.AssertIsLessOrEqual(threshold, approved)
	return nil
}

func (c *Circuit) bindPolicyKeys(api frontend.API, bapi *uints.Bytes, curve twistededwards.Curve, counts [RoleCount]frontend.Variable) error {
	for role := 0; role < RoleCount; role++ {
		for slot := 0; slot < MaxKeys; slot++ {
			idx := role*MaxKeys + slot
			inRange := cmp.IsLess(api, slot, counts[role])
			off := 8 + idx*32
			keyBytes := c.Policy[off : off+32]
			zero := isZero(api, bapi, keyBytes)
			// Unused slots are zero. Used slots are nonzero compressed keys.
			api.AssertIsEqual(api.Mul(api.Sub(1, inRange), api.Sub(1, zero)), 0)
			api.AssertIsEqual(api.Mul(inRange, zero), 0)

			curve.AssertIsOnCurve(c.PolicyPub[idx].A)
			c.assertCompressed(api, bapi, c.PolicyPub[idx].A, keyBytes, inRange)
		}
	}
	for i := 0; i < MaxKeys; i++ {
		curve.AssertIsOnCurve(c.DummyPub[i].A)
		curve.AssertIsOnCurve(c.DummySig[i].R)
		curve.AssertIsOnCurve(c.AuthSig[i].R)
	}
	return nil
}

// rejectMixedOrderKeys requires every policy public key to lie in the
// prime-order subgroup. gnark EdDSA accepts a mixed-order key, and the same
// secret can then occupy two slots under two encodings. [order]A is the
// identity only for a subgroup point. The Edwards subgroup order is odd, so a
// torsion component survives that multiplication.
func (c *Circuit) rejectMixedOrderKeys(api frontend.API, curve twistededwards.Curve) {
	order := curve.Params().Order
	for i := 0; i < RoleCount*MaxKeys; i++ {
		cleared := curve.ScalarMul(c.PolicyPub[i].A, order)
		api.AssertIsEqual(cleared.X, 0)
		api.AssertIsEqual(cleared.Y, 1)
	}
}

func (c *Circuit) rejectDuplicateKeys(api frontend.API, bapi *uints.Bytes, counts [RoleCount]frontend.Variable) {
	for a := 0; a < RoleCount*MaxKeys; a++ {
		for b := a + 1; b < RoleCount*MaxKeys; b++ {
			aLive := cmp.IsLess(api, a%MaxKeys, counts[a/MaxKeys])
			bLive := cmp.IsLess(api, b%MaxKeys, counts[b/MaxKeys])
			same := bytesEqual(api, bapi, c.Policy[8+a*32:8+a*32+32], c.Policy[8+b*32:8+b*32+32])
			api.AssertIsEqual(api.Mul(aLive, bLive, same), 0)
		}
	}
}

func (c *Circuit) roleKey(api frontend.API, role frontend.Variable, slot int) eddsa.PublicKey {
	var out eddsa.PublicKey
	out.A.X = 0
	out.A.Y = 1
	for r := 0; r < RoleCount; r++ {
		hit := api.IsZero(api.Sub(role, r))
		src := c.PolicyPub[r*MaxKeys+slot]
		out.A.X = api.Select(hit, src.A.X, out.A.X)
		out.A.Y = api.Select(hit, src.A.Y, out.A.Y)
	}
	return out
}

// assertCompressed checks the RFC 8032 encoding used by gnark-crypto:
// little-endian Y, with the high bit set when X is lexicographically largest.
// The check is enforced only when enforce is 1. The unused-slot encoding is
// the all-zero key, which is not a curve point.
func (c *Circuit) assertCompressed(api frontend.API, bapi *uints.Bytes, p twistededwards.Point, key []uints.U8, enforce frontend.Variable) {
	yBits := api.ToBinary(p.Y, 255)
	sign := cmp.IsLess(api, HalfScalar, p.X)
	var bits []frontend.Variable
	for i := 0; i < 32; i++ {
		bits = append(bits, bapi.ToBits(key[i])...)
	}
	for i := 0; i < 255; i++ {
		api.AssertIsEqual(api.Mul(enforce, api.Sub(bits[i], yBits[i])), 0)
	}
	api.AssertIsEqual(api.Mul(enforce, api.Sub(bits[255], sign)), 0)
}

func (c *Circuit) indexedRoot(api frontend.API, bapi *uints.Bytes, perm *poseidon2.Permutation, storedZero frontend.Variable) frontend.Variable {
	keyHi, keyLo := limbsOf(api, bapi, c.PolicyKey[:])
	leafKeyHi, leafKeyLo := limbsOf(api, bapi, c.LeafKey[:])
	leafNextHi, leafNextLo := limbsOf(api, bapi, c.LeafNext[:])
	leafValHi, leafValLo := limbsOf(api, bapi, c.LeafValue[:])
	storedHi, storedLo := limbsOf(api, bapi, c.Stored[:])

	// Absent policy: the opened leaf is the low leaf, and the key is not present.
	lowBefore := lessThan(api, leafKeyHi, leafKeyLo, keyHi, keyLo)
	nextZero := api.And(api.IsZero(leafNextHi), api.IsZero(leafNextLo))
	beforeNext := lessThan(api, keyHi, keyLo, leafNextHi, leafNextLo)
	api.AssertIsEqual(api.Mul(storedZero, api.Sub(1, lowBefore)), 0)
	api.AssertIsEqual(api.Mul(storedZero, api.Sub(1, api.Or(nextZero, beforeNext))), 0)

	// Present policy: the opened leaf is exactly this key and the stored commitment.
	api.AssertIsEqual(api.Mul(api.Sub(1, storedZero), api.Sub(leafKeyHi, keyHi)), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, storedZero), api.Sub(leafKeyLo, keyLo)), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, storedZero), api.Sub(leafValHi, storedHi)), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, storedZero), api.Sub(leafValLo, storedLo)), 0)

	cur := leafHash(perm, leafKeyHi, leafKeyLo, leafNextHi, leafNextLo, leafValHi, leafValLo)
	bits := api.ToBinary(c.LeafIndex, TreeDepth)
	for level := 0; level < TreeDepth; level++ {
		sib := c.Siblings[level]
		left := api.Select(bits[level], sib, cur)
		right := api.Select(bits[level], cur, sib)
		cur = perm.Compress(left, right)
	}
	return cur
}

func leafHash(perm *poseidon2.Permutation, keyHi, keyLo, nextHi, nextLo, valHi, valLo frontend.Variable) frontend.Variable {
	return perm.Compress(
		perm.Compress(LeafTag, perm.Compress(keyHi, keyLo)),
		perm.Compress(perm.Compress(nextHi, nextLo), perm.Compress(valHi, valLo)),
	)
}

func signedMessage(api frontend.API, senderHi, senderLo, sighashHi, sighashLo frontend.Variable) (frontend.Variable, error) {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return nil, err
	}
	h.Write(MessageDomain, senderHi, senderLo, sighashHi, sighashLo)
	return h.Sum(), nil
}

func lessThan(api frontend.API, hi1, lo1, hi2, lo2 frontend.Variable) frontend.Variable {
	hiLt := cmp.IsLess(api, hi1, hi2)
	hiEq := api.IsZero(api.Sub(hi1, hi2))
	loLt := cmp.IsLess(api, lo1, lo2)
	return api.Or(hiLt, api.And(hiEq, loLt))
}

func selectPub(api frontend.API, sel frontend.Variable, a, b eddsa.PublicKey) eddsa.PublicKey {
	var out eddsa.PublicKey
	out.A.X = api.Select(sel, a.A.X, b.A.X)
	out.A.Y = api.Select(sel, a.A.Y, b.A.Y)
	return out
}

func selectSig(api frontend.API, sel frontend.Variable, a, b eddsa.Signature) eddsa.Signature {
	var out eddsa.Signature
	out.R.X = api.Select(sel, a.R.X, b.R.X)
	out.R.Y = api.Select(sel, a.R.Y, b.R.Y)
	out.S = api.Select(sel, a.S, b.S)
	return out
}

func keccak(api frontend.API, in []uints.U8) ([]uints.U8, error) {
	h, err := sha3.NewLegacyKeccak256(api)
	if err != nil {
		return nil, err
	}
	h.Write(in)
	return h.Sum(), nil
}

func concat(a, b []uints.U8) []uints.U8 {
	out := make([]uints.U8, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}

func assertBytesEq(bapi *uints.Bytes, a, b []uints.U8) {
	for i := range a {
		bapi.AssertIsEqual(a[i], b[i])
	}
}

func limbsOf(api frontend.API, bapi *uints.Bytes, in []uints.U8) (frontend.Variable, frontend.Variable) {
	var hi frontend.Variable = 0
	var lo frontend.Variable = 0
	for i := 0; i < 16; i++ {
		hi = api.Add(api.Mul(hi, 256), bapi.Value(in[i]))
		lo = api.Add(api.Mul(lo, 256), bapi.Value(in[16+i]))
	}
	return hi, lo
}

func isZero(api frontend.API, bapi *uints.Bytes, in []uints.U8) frontend.Variable {
	var acc frontend.Variable = 0
	for _, b := range in {
		acc = api.Add(acc, bapi.Value(b))
	}
	return api.IsZero(acc)
}

func bytesEqual(api frontend.API, bapi *uints.Bytes, a, b []uints.U8) frontend.Variable {
	var same frontend.Variable = 1
	for i := range a {
		eq := api.IsZero(api.Sub(bapi.Value(a[i]), bapi.Value(b[i])))
		same = api.Mul(same, eq)
	}
	return same
}

func selectBytes(bapi *uints.Bytes, sel frontend.Variable, a, b []uints.U8) []uints.U8 {
	out := make([]uints.U8, len(a))
	for i := range a {
		out[i] = bapi.Select(sel, a[i], b[i])
	}
	return out
}
