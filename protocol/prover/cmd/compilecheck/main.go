package main

import (
	"fmt"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/siriusthemaster/private-policy-keystore/prover/circuit"
)

func main() {
	start := time.Now()
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit.Circuit{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("constraints=%d public=%d secret=%d compile=%s\n",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables(), time.Since(start))
}
