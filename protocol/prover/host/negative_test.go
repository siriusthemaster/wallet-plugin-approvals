package host

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSignatureReuseRejectedByProver(t *testing.T) {
	keys := os.Getenv("PPK_KEYS")
	if keys == "" {
		keys = filepath.Join("..", "keys")
	}
	if _, err := os.Stat(filepath.Join(keys, "proving.key")); err != nil {
		t.Skip("proving key not built")
	}
	bin := "/tmp/ppk"
	if _, err := os.Stat(bin); err != nil {
		t.Skip("prover binary not built")
	}

	req := validPrivateRequest(t)
	req["sighash"] = hexOf(repeat(0x03))
	path := filepath.Join(t.TempDir(), "reuse.json")
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "prove", path)
	cmd.Env = append(os.Environ(), "PPK_KEYS="+keys)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("signatures for one sighash produced a proof for another: %s", out)
	}
}

func validPrivateRequest(t *testing.T) map[string]any {
	t.Helper()
	secrets := make([][]byte, 9)
	policy := make([]byte, 328)
	policy[0] = 1
	policy[1] = 1
	policy[2] = 2
	policy[3] = 2
	policy[4] = 2
	policy[5] = 3
	policy[6] = 3
	policy[7] = 3
	for i := 0; i < 9; i++ {
		priv, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		secrets[i] = priv.Bytes()
		pub := PublicKeyBytes(priv)
		copy(policy[8+i*32:], pub[:])
	}
	verifier, err := ParseHex32("0000000000000000000000000000000000000000000000000000000000000007")
	if err != nil {
		t.Fatal(err)
	}
	copy(policy[296:], verifier[:])
	var secret32 [32]byte
	secret32[0] = 0x11
	policyKey := PolicyHash(secret32, policy)
	salt := Salt(secret32, 0)
	sph := SenderPolicyHash(salt, policyKey)
	var sender, sighash [32]byte
	copy(sender[:], repeat(0x01))
	copy(sighash[:], repeat(0x02))
	sigs := make([]string, 3)
	for i := 0; i < 3; i++ {
		priv, err := parsePriv(secrets[i])
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(priv, sender, sighash)
		if err != nil {
			t.Fatal(err)
		}
		sigs[i] = hexOf(sig)
	}
	tree := NewTree()
	return map[string]any{
		"secret":              hexOf(secret32[:]),
		"salt":                hexOf(salt[:]),
		"policyKey":           hexOf(policyKey[:]),
		"policy":              hexOf(policy),
		"stored":              hexOf(make([]byte, 32)),
		"senderCommitment":    hexOf(sender[:]),
		"sighash":             hexOf(sighash[:]),
		"root":                pad64(tree.Root().Text(16)),
		"senderPolicyHash":    hexOf(sph[:]),
		"policyKeyPublic":     hexOf(make([]byte, 32)),
		"policyHashPublic":    hexOf(make([]byte, 32)),
		"verifierId":          hexOf(verifier[:]),
		"senderPolicyPresent": 1,
		"publicPath":          0,
		"isUpdate":            0,
		"recovery":            0,
		"authUsed":            []int{1, 1, 0},
		"authSig":             []string{sigs[0], sigs[1], sigs[2]},
		"treeOps":             []any{},
	}
}

func repeat(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func hexOf(in []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(in)*2)
	for i, b := range in {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}

func pad64(s string) string {
	for len(s) < 64 {
		s = "0" + s
	}
	return s
}
