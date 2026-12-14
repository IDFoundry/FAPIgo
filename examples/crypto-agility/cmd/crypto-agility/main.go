// Command crypto-agility walks one authorization server and three
// relying parties through moving ID tokens and client assertions from
// ES256 to ES384, the six steps of FAPIgo's crypto-agility guide, then
// one relying party on to the post-quantum ML-DSA-65 and ML-DSA-87, and
// prints what each relying party got at every step, refusals included.
//
//	go run ./cmd/crypto-agility
//
// Everything runs in this process, on a loopback listener, and is gone
// when it exits.
package main

import (
	"context"
	"log"
	"os"

	"go.idfoundry.dev/fapigo/examples/crypto-agility/agility"
)

func main() {
	steps, err := agility.Run(context.Background())
	if printErr := agility.Print(os.Stdout, steps); printErr != nil {
		log.Fatal(printErr)
	}
	if err != nil {
		log.Fatal(err)
	}
}
