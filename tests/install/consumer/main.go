package main

import (
	"fmt"
	"log"

	falcon "github.com/deltartificial/falcon/bindings/go"
)

func main() {
	var seed [falcon.SeedSize]byte
	var randomness [falcon.RandomnessSize]byte
	for i := range seed {
		seed[i] = 42
	}
	signingKey, verifyingKey, err := falcon.GenerateKey(falcon.Falcon512, seed)
	if err != nil {
		log.Fatal(err)
	}
	signature, err := signingKey.Sign(randomness, []byte("context"), falcon.HashRaw, []byte("message"))
	if err != nil {
		log.Fatal(err)
	}
	if err := verifyingKey.Verify(signature, []byte("context"), falcon.HashRaw, []byte("message")); err != nil {
		log.Fatal(err)
	}
	if verifyingKey.Verify(signature, []byte("context"), falcon.HashRaw, []byte("other")) == nil {
		log.Fatal("a signature of another message verified")
	}
	fmt.Printf("go: keygen, sign and verify ok (%d byte signature)\n", len(signature))
}
