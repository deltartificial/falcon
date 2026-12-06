package main

import (
	"fmt"
	"log"

	fndsa "github.com/deltartificial/zig-fn-dsa/bindings/go"
)

func main() {
	var seed [fndsa.SeedSize]byte
	var randomness [fndsa.RandomnessSize]byte
	for i := range seed {
		seed[i] = 42
	}
	signingKey, verifyingKey, err := fndsa.GenerateKey(fndsa.Falcon512, seed)
	if err != nil {
		log.Fatal(err)
	}
	signature, err := signingKey.Sign(randomness, []byte("context"), fndsa.HashRaw, []byte("message"))
	if err != nil {
		log.Fatal(err)
	}
	if err := verifyingKey.Verify(signature, []byte("context"), fndsa.HashRaw, []byte("message")); err != nil {
		log.Fatal(err)
	}
	if verifyingKey.Verify(signature, []byte("context"), fndsa.HashRaw, []byte("other")) == nil {
		log.Fatal("a signature of another message verified")
	}
	fmt.Printf("go: keygen, sign and verify ok (%d byte signature)\n", len(signature))
}
