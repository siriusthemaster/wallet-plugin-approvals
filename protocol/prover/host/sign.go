package host

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards/eddsa"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/hash"
	circuiteddsa "github.com/consensys/gnark/std/signature/eddsa"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
)

const SignatureBytes = 64

// SignedMessage is the field element each signer signs.
// It binds the sender commitment and the sighash, so a signature for one
// action cannot be reused for another.
func SignedMessage(sender, sighash [32]byte) []byte {
	h := mimc.NewHasher()
	var domain, sHi, sLo, hHi, hLo fr.Element
	domain.SetBigInt(circuit.MessageDomain)
	sh, sl := Split(sender)
	hh, hl := Split(sighash)
	sHi.SetBigInt(sh)
	sLo.SetBigInt(sl)
	hHi.SetBigInt(hh)
	hLo.SetBigInt(hl)
	h.WriteElements(domain, sHi, sLo, hHi, hLo)
	sum := h.SumDigest()
	out := sum.Bytes()
	return out[:]
}

func GenerateKey() (*eddsa.PrivateKey, error) {
	return eddsa.GenerateKey(rand.Reader)
}

func parsePriv(raw []byte) (*eddsa.PrivateKey, error) {
	var priv eddsa.PrivateKey
	if _, err := priv.SetBytes(raw); err != nil {
		return nil, err
	}
	return &priv, nil
}

func PublicKeyBytes(priv *eddsa.PrivateKey) [32]byte {
	raw := priv.PublicKey.Bytes()
	var out [32]byte
	copy(out[:], raw)
	return out
}

func Sign(priv *eddsa.PrivateKey, sender, sighash [32]byte) ([]byte, error) {
	return priv.Sign(SignedMessage(sender, sighash), hash.MIMC_BLS12_381.New())
}

func AssignPublicKey(dst *circuiteddsa.PublicKey, compressed []byte) error {
	if len(compressed) != 32 {
		return fmt.Errorf("public key must be 32 bytes")
	}
	var point twistededwards.PointAffine
	if _, err := point.SetBytes(compressed); err != nil {
		return err
	}
	if !point.IsInSubGroup() {
		return fmt.Errorf("public key is not in the prime-order subgroup")
	}
	if point.X.IsZero() && point.Y.IsOne() {
		return fmt.Errorf("public key is the identity")
	}
	dst.Assign(tedwards.BLS12_381, compressed)
	return nil
}

func AssignSignature(dst *circuiteddsa.Signature, raw []byte) error {
	if len(raw) != SignatureBytes {
		return fmt.Errorf("signature must be %d bytes", SignatureBytes)
	}
	var sig eddsa.Signature
	if _, err := sig.SetBytes(raw); err != nil {
		return err
	}
	dst.Assign(tedwards.BLS12_381, raw)
	return nil
}

func DummyMaterial(sender, sighash [32]byte) (circuiteddsa.PublicKey, circuiteddsa.Signature, error) {
	priv, err := GenerateKey()
	if err != nil {
		return circuiteddsa.PublicKey{}, circuiteddsa.Signature{}, err
	}
	sig, err := Sign(priv, sender, sighash)
	if err != nil {
		return circuiteddsa.PublicKey{}, circuiteddsa.Signature{}, err
	}
	var pub circuiteddsa.PublicKey
	var out circuiteddsa.Signature
	if err := AssignPublicKey(&pub, priv.PublicKey.Bytes()); err != nil {
		return circuiteddsa.PublicKey{}, circuiteddsa.Signature{}, err
	}
	if err := AssignSignature(&out, sig); err != nil {
		return circuiteddsa.PublicKey{}, circuiteddsa.Signature{}, err
	}
	return pub, out, nil
}

func PointCoords(compressed []byte) (x, y *big.Int, err error) {
	var point twistededwards.PointAffine
	if _, err := point.SetBytes(compressed); err != nil {
		return nil, nil, err
	}
	return point.X.BigInt(new(big.Int)), point.Y.BigInt(new(big.Int)), nil
}
