package fndsa

import (
	"crypto"
	"crypto/rand"
	"io"
)

// SignerOptions are the crypto.SignerOpts of Signer: Hash names the hash the message was
// pre-hashed with (0 for a raw message) and Context is the signing context.
type SignerOptions struct {
	Hash    crypto.Hash
	Context []byte
}

// HashFunc returns o.Hash, 0 for a nil o.
func (o *SignerOptions) HashFunc() crypto.Hash {
	if o == nil {
		return 0
	}
	return o.Hash
}

var hashIDs = map[crypto.Hash]HashID{
	0:                 HashRaw,
	crypto.SHA256:     HashSHA256,
	crypto.SHA384:     HashSHA384,
	crypto.SHA512:     HashSHA512,
	crypto.SHA512_256: HashSHA512_256,
	crypto.SHA3_256:   HashSHA3_256,
	crypto.SHA3_384:   HashSHA3_384,
	crypto.SHA3_512:   HashSHA3_512,
}

// Signer is the crypto.Signer of k: it signs with randomness from crypto/rand.
func (k *SigningKey) Signer() crypto.Signer { return signer{k} }

type signer struct{ key *SigningKey }

func (s signer) Public() crypto.PublicKey { return s.key.VerifyingKey() }

// Sign signs message, raw when opts.HashFunc() is 0, else as the digest of that hash, with the
// context of opts when it is a *SignerOptions. The randomness comes from random, or crypto/rand
// when random is nil.
func (s signer) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var context []byte
	hash := crypto.Hash(0)
	if opts != nil {
		hash = opts.HashFunc()
	}
	if options, ok := opts.(*SignerOptions); ok && options != nil {
		context = options.Context
	}
	hashID, ok := hashIDs[hash]
	if !ok {
		return nil, ErrInvalidArgument
	}
	if random == nil {
		random = rand.Reader
	}
	var randomness [RandomnessSize]byte
	defer clear(randomness[:])
	if _, err := io.ReadFull(random, randomness[:]); err != nil {
		return nil, err
	}
	return s.key.Sign(randomness, context, hashID, message)
}
