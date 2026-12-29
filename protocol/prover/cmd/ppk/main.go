package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards/eddsa"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
	"github.com/siriusthemaster/private-policy-keystore/prover/host"
)

type treeOp struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type proveRequest struct {
	Secret              string     `json:"secret"`
	Salt                string     `json:"salt"`
	PolicyKey           string     `json:"policyKey"`
	Policy              string     `json:"policy"`
	Stored              string     `json:"stored"`
	SenderCommitment    string     `json:"senderCommitment"`
	Sighash             string     `json:"sighash"`
	Root                string     `json:"root"`
	SenderPolicyHash    string     `json:"senderPolicyHash"`
	PolicyKeyPublic     string     `json:"policyKeyPublic"`
	PolicyHashPublic    string     `json:"policyHashPublic"`
	VerifierID          string     `json:"verifierId"`
	SenderPolicyPresent int        `json:"senderPolicyPresent"`
	PublicPath          int        `json:"publicPath"`
	IsUpdate            int        `json:"isUpdate"`
	Recovery            int        `json:"recovery"`
	AuthUsed            []int      `json:"authUsed"`
	AuthSig             []string   `json:"authSig"`
	TreeOps             []treeOp   `json:"treeOps"`
	Siblings            []string   `json:"siblings"`
	LeafIndex           *uint32    `json:"leafIndex"`
	LeafKey             string     `json:"leafKey"`
	LeafNext            string     `json:"leafNext"`
	LeafValue           string     `json:"leafValue"`
}

type proveResponse struct {
	ProofHex     string   `json:"proofHex"`
	PublicInputs []string `json:"publicInputs"`
	ProveMillis  int64    `json:"proveMillis"`
	LoadMillis   int64    `json:"loadMillis"`
	ProofBytes   int      `json:"proofBytes"`
}

type prover struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
}

func main() {
	std.RegisterHints()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ppk setup|prove|serve|merkle|keygen|sign|pubkey")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "setup":
		if err := runSetup(flagDir()); err != nil {
			fatal(err)
		}
	case "prove":
		if len(os.Args) < 3 {
			fatal(fmt.Errorf("prove needs a request path"))
		}
		if err := runProve(flagDir(), os.Args[2]); err != nil {
			fatal(err)
		}
	case "serve":
		addr := "127.0.0.1:8757"
		if len(os.Args) >= 3 {
			addr = os.Args[2]
		}
		if err := runServe(flagDir(), addr); err != nil {
			fatal(err)
		}
	case "merkle":
		if len(os.Args) < 3 {
			fatal(fmt.Errorf("merkle needs a request path"))
		}
		if err := runMerkle(os.Args[2]); err != nil {
			fatal(err)
		}
	case "keygen":
		if err := runKeygen(); err != nil {
			fatal(err)
		}
	case "sign":
		if len(os.Args) < 3 {
			fatal(fmt.Errorf("sign needs a request path"))
		}
		if err := runSign(os.Args[2]); err != nil {
			fatal(err)
		}
	case "pubkey":
		if len(os.Args) < 3 {
			fatal(fmt.Errorf("pubkey needs a private key"))
		}
		if err := runPubkey(os.Args[2]); err != nil {
			fatal(err)
		}
	default:
		fatal(fmt.Errorf("unknown command %s", os.Args[1]))
	}
}

func flagDir() string {
	if len(os.Args) >= 3 && os.Args[1] == "setup" {
		return os.Args[2]
	}
	if v := os.Getenv("PPK_KEYS"); v != "" {
		return v
	}
	return "keys"
}

func runSetup(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	start := time.Now()
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit.Circuit{})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "compiled constraints=%d in %s\n", ccs.GetNbConstraints(), time.Since(start))
	setupStart := time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "setup finished in %s\n", time.Since(setupStart))
	if err := writeCCS(filepath.Join(dir, "circuit.ccs"), ccs); err != nil {
		return err
	}
	if err := writeObj(filepath.Join(dir, "proving.key"), pk); err != nil {
		return err
	}
	if err := writeObj(filepath.Join(dir, "verifying.key"), vk); err != nil {
		return err
	}
	solPath := filepath.Join(dir, "Groth16Verifier.sol")
	f, err := os.Create(solPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := vk.ExportSolidity(f, solidity.WithPragmaVersion("^0.8.25")); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote verifier %s\n", solPath)
	return nil
}

func loadProver(dir string) (*prover, time.Duration, error) {
	start := time.Now()
	ccs, err := readCCS(filepath.Join(dir, "circuit.ccs"))
	if err != nil {
		return nil, 0, err
	}
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	if err := readProvingKey(filepath.Join(dir, "proving.key"), pk); err != nil {
		return nil, 0, err
	}
	return &prover{ccs: ccs, pk: pk}, time.Since(start), nil
}

func runProve(dir, reqPath string) error {
	raw, err := os.ReadFile(reqPath)
	if err != nil {
		return err
	}
	p, load, err := loadProver(dir)
	if err != nil {
		return err
	}
	resp, err := p.prove(raw, load)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(resp)
}

func runServe(dir, addr string) error {
	p, load, err := loadProver(dir)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "prover ready on %s load=%s\n", addr, load)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			reader := bufio.NewReader(c)
			line, err := reader.ReadBytes('\n')
			if err != nil && err != io.EOF {
				return
			}
			resp, err := p.prove(line, 0)
			if err != nil {
				_ = json.NewEncoder(c).Encode(map[string]string{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(c).Encode(resp)
		}(conn)
	}
}

func (p *prover) prove(raw []byte, load time.Duration) (proveResponse, error) {
	var req proveRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return proveResponse{}, err
	}
	assignment, pubs, err := assignmentFrom(req)
	if err != nil {
		return proveResponse{}, err
	}
	witness, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		return proveResponse{}, err
	}
	start := time.Now()
	proof, err := groth16.Prove(p.ccs, p.pk, witness, solidity.WithProverTargetSolidityVerifier(backend.GROTH16))
	if err != nil {
		return proveResponse{}, err
	}
	elapsed := time.Since(start)
	solProof, ok := proof.(interface{ MarshalSolidity() []byte })
	if !ok {
		return proveResponse{}, fmt.Errorf("proof cannot be marshaled for Solidity")
	}
	blob := solProof.MarshalSolidity()
	return proveResponse{
		ProofHex:     hex.EncodeToString(blob),
		PublicInputs: pubs,
		ProveMillis:  elapsed.Milliseconds(),
		LoadMillis:   load.Milliseconds(),
		ProofBytes:   len(blob),
	}, nil
}

func assignmentFrom(req proveRequest) (*circuit.Circuit, []string, error) {
	secret, err := host.ParseHex32(req.Secret)
	if err != nil {
		return nil, nil, err
	}
	salt, err := host.ParseHex32(req.Salt)
	if err != nil {
		return nil, nil, err
	}
	policyKey, err := host.ParseHex32(req.PolicyKey)
	if err != nil {
		return nil, nil, err
	}
	stored, err := host.ParseHex32(req.Stored)
	if err != nil {
		return nil, nil, err
	}
	sender, err := host.ParseHex32(req.SenderCommitment)
	if err != nil {
		return nil, nil, err
	}
	sighash, err := host.ParseHex32(req.Sighash)
	if err != nil {
		return nil, nil, err
	}
	policy, err := host.ParseHex(req.Policy)
	if err != nil {
		return nil, nil, err
	}
	if len(policy) != circuit.PolicyBytes {
		return nil, nil, fmt.Errorf("policy must be %d bytes", circuit.PolicyBytes)
	}
	if len(req.AuthUsed) != circuit.MaxKeys || len(req.AuthSig) != circuit.MaxKeys {
		return nil, nil, fmt.Errorf("auth arrays must have length %d", circuit.MaxKeys)
	}

	var c circuit.Circuit
	host.Fill32(&c.Secret, secret)
	host.Fill32(&c.Salt, salt)
	host.Fill32(&c.PolicyKey, policyKey)
	host.Fill32(&c.Stored, stored)
	copy(c.Policy[:], host.U8s(policy))
	c.SenderPolicyPresent = req.SenderPolicyPresent
	c.PublicPath = req.PublicPath
	c.IsUpdate = req.IsUpdate
	c.Recovery = req.Recovery

	dummyPub, dummySig, err := host.DummyMaterial(sender, sighash)
	if err != nil {
		return nil, nil, err
	}
	for role := 0; role < circuit.RoleCount; role++ {
		count := int(policy[5+role])
		for slot := 0; slot < circuit.MaxKeys; slot++ {
			idx := role*circuit.MaxKeys + slot
			off := 8 + idx*32
			if slot < count {
				if err := host.AssignPublicKey(&c.PolicyPub[idx], policy[off:off+32]); err != nil {
					return nil, nil, fmt.Errorf("policy key %d: %w", idx, err)
				}
			} else {
				c.PolicyPub[idx] = dummyPub
			}
		}
	}
	for i := 0; i < circuit.MaxKeys; i++ {
		c.AuthUsed[i] = req.AuthUsed[i]
		c.DummyPub[i] = dummyPub
		c.DummySig[i] = dummySig
		if req.AuthUsed[i] == 1 {
			raw, err := host.ParseHex(req.AuthSig[i])
			if err != nil {
				return nil, nil, err
			}
			if err := host.AssignSignature(&c.AuthSig[i], raw); err != nil {
				return nil, nil, err
			}
		} else {
			c.AuthSig[i] = dummySig
		}
	}

	opening, err := openingFrom(req, policyKey)
	if err != nil {
		return nil, nil, err
	}
	c.LeafIndex = opening.Index
	host.Fill32(&c.LeafKey, opening.Leaf.Key)
	host.Fill32(&c.LeafNext, opening.Leaf.Next)
	host.Fill32(&c.LeafValue, opening.Leaf.Value)
	for i := 0; i < circuit.TreeDepth; i++ {
		c.Siblings[i] = opening.Siblings[i]
	}
	if req.PublicPath == 0 && req.Root != "" {
		rootWord, err := parseRoot(req.Root)
		if err != nil {
			return nil, nil, err
		}
		if new(big.Int).SetBytes(rootWord[:]).Cmp(opening.Root) != 0 {
			return nil, nil, fmt.Errorf("request root does not match the tree opening")
		}
	}

	limbs := make([]string, 0, 17)
	assign := func(hi, lo *frontend.Variable, word string) error {
		w, err := host.ParseHex32(word)
		if err != nil {
			return err
		}
		h, l := host.Split(w)
		*hi = h
		*lo = l
		limbs = append(limbs, h.String(), l.String())
		return nil
	}
	if err := assign(&c.SenderCommitmentHi, &c.SenderCommitmentLo, req.SenderCommitment); err != nil {
		return nil, nil, err
	}
	if err := assign(&c.SighashHi, &c.SighashLo, req.Sighash); err != nil {
		return nil, nil, err
	}
	rootHex := req.Root
	if req.PublicPath == 1 {
		rootHex = fmt.Sprintf("%064x", 0)
	}
	if err := assign(&c.RootHi, &c.RootLo, rootHex); err != nil {
		return nil, nil, err
	}
	if err := assign(&c.SenderPolicyHashHi, &c.SenderPolicyHashLo, req.SenderPolicyHash); err != nil {
		return nil, nil, err
	}
	if err := assign(&c.PolicyKeyPublicHi, &c.PolicyKeyPublicLo, req.PolicyKeyPublic); err != nil {
		return nil, nil, err
	}
	if err := assign(&c.PolicyHashPublicHi, &c.PolicyHashPublicLo, req.PolicyHashPublic); err != nil {
		return nil, nil, err
	}
	if err := assign(&c.VerifierIDHi, &c.VerifierIDLo, req.VerifierID); err != nil {
		return nil, nil, err
	}
	limbs = append(limbs, fmt.Sprintf("%d", req.SenderPolicyPresent), fmt.Sprintf("%d", req.PublicPath), fmt.Sprintf("%d", req.IsUpdate))
	return &c, limbs, nil
}

func openingFrom(req proveRequest, policyKey [32]byte) (host.Opening, error) {
	if len(req.TreeOps) > 0 || req.LeafIndex == nil {
		tree := host.NewTree()
		for _, op := range req.TreeOps {
			key, err := host.ParseHex32(op.Key)
			if err != nil {
				return host.Opening{}, err
			}
			value, err := host.ParseHex32(op.Value)
			if err != nil {
				return host.Opening{}, err
			}
			if err := tree.Set(key, value); err != nil {
				return host.Opening{}, err
			}
		}
		return tree.Open(policyKey), nil
	}
	var opening host.Opening
	opening.Index = *req.LeafIndex
	var err error
	opening.Leaf.Key, err = host.ParseHex32(req.LeafKey)
	if err != nil {
		return host.Opening{}, err
	}
	opening.Leaf.Next, err = host.ParseHex32(req.LeafNext)
	if err != nil {
		return host.Opening{}, err
	}
	opening.Leaf.Value, err = host.ParseHex32(req.LeafValue)
	if err != nil {
		return host.Opening{}, err
	}
	if len(req.Siblings) != circuit.TreeDepth {
		return host.Opening{}, fmt.Errorf("need %d siblings", circuit.TreeDepth)
	}
	for i := 0; i < circuit.TreeDepth; i++ {
		sib, ok := new(big.Int).SetString(trim0x(req.Siblings[i]), 16)
		if !ok {
			return host.Opening{}, fmt.Errorf("bad sibling %d", i)
		}
		opening.Siblings[i] = sib
	}
	return opening, nil
}

func parseRoot(s string) ([32]byte, error) {
	s = trim0x(s)
	if len(s) < 64 {
		s = fmt.Sprintf("%064s", s)
		s = replaceSpaces(s)
	}
	return host.ParseHex32(s)
}

type merkleRequest struct {
	Ops       []treeOp `json:"ops"`
	Leaves    []treeOp `json:"leaves"`
	PolicyKey string   `json:"policyKey"`
}

func runMerkle(reqPath string) error {
	raw, err := os.ReadFile(reqPath)
	if err != nil {
		return err
	}
	var req merkleRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return err
	}
	ops := req.Ops
	if len(ops) == 0 {
		ops = req.Leaves
	}
	tree := host.NewTree()
	for _, op := range ops {
		key, err := host.ParseHex32(op.Key)
		if err != nil {
			return err
		}
		value, err := host.ParseHex32(op.Value)
		if err != nil {
			return err
		}
		if err := tree.Set(key, value); err != nil {
			return err
		}
	}
	policyKey, err := host.ParseHex32(req.PolicyKey)
	if err != nil {
		return err
	}
	opening := tree.Open(policyKey)
	sibs := make([]string, len(opening.Siblings))
	for i, s := range opening.Siblings {
		sibs[i] = fmt.Sprintf("%064x", s)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"root":      fmt.Sprintf("%064x", opening.Root),
		"siblings":  sibs,
		"leafIndex": opening.Index,
		"leafKey":   hex.EncodeToString(opening.Leaf.Key[:]),
		"leafNext":  hex.EncodeToString(opening.Leaf.Next[:]),
		"leafValue": hex.EncodeToString(opening.Leaf.Value[:]),
		"lowIndex":  opening.LowIndex,
	})
}

func runKeygen() error {
	priv, err := host.GenerateKey()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{
		"secret": hex.EncodeToString(priv.Bytes()),
		"public": hex.EncodeToString(priv.PublicKey.Bytes()),
	})
}

func runSign(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var req struct {
		Secret  string `json:"secret"`
		Sender  string `json:"sender"`
		Sighash string `json:"sighash"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return err
	}
	sec, err := host.ParseHex(req.Secret)
	if err != nil {
		return err
	}
	var priv eddsa.PrivateKey
	if _, err := priv.SetBytes(sec); err != nil {
		return err
	}
	sender, err := host.ParseHex32(req.Sender)
	if err != nil {
		return err
	}
	sighash, err := host.ParseHex32(req.Sighash)
	if err != nil {
		return err
	}
	sig, err := host.Sign(&priv, sender, sighash)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"signature": hex.EncodeToString(sig)})
}

func runPubkey(secretHex string) error {
	sec, err := host.ParseHex(secretHex)
	if err != nil {
		return err
	}
	var priv eddsa.PrivateKey
	if _, err := priv.SetBytes(sec); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(priv.PublicKey.Bytes()))
	return nil
}

func replaceSpaces(s string) string {
	out := []byte(s)
	for i, b := range out {
		if b == ' ' {
			out[i] = '0'
		}
	}
	return string(out)
}

func trim0x(s string) string {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}
	return s
}

func writeObj(path string, obj io.WriterTo) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = obj.WriteTo(f)
	return err
}

func readProvingKey(path string, pk groth16.ProvingKey) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = pk.UnsafeReadFrom(f)
	return err
}

func writeCCS(path string, ccs constraint.ConstraintSystem) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = ccs.WriteTo(f)
	return err
}

func readCCS(path string) (constraint.ConstraintSystem, error) {
	ccs := groth16.NewCS(ecc.BLS12_381)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, err = ccs.ReadFrom(f)
	return ccs, err
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

var _ = tedwards.BLS12_381
