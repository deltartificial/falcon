package fndsa

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"testing"
)

func randomKey(t testing.TB, d Degree) (*SigningKey, *VerifyingKey) {
	var seed [SeedSize]byte
	rand.Read(seed[:])
	sk, vk, err := GenerateKey(d, seed)
	if err != nil {
		t.Fatal(err)
	}
	return sk, vk
}

func TestRoundTrip(t *testing.T) {
	for _, d := range degrees {
		sk, vk := randomKey(t, d)
		if sk.Degree() != d || vk.Degree() != d || len(vk.Bytes()) != d.VerifyingKeySize() {
			t.Fatal("degree")
		}
		if !sk.VerifyingKey().Equal(vk) {
			t.Fatal("verifying key of the signing key")
		}
		decoded, err := NewSigningKey(sk.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		var randomness [RandomnessSize]byte
		rand.Read(randomness[:])
		signature, err := decoded.Sign(randomness, []byte("context"), HashRaw, []byte("message"))
		if err != nil {
			t.Fatal(err)
		}
		if len(signature) != d.SignatureSize() {
			t.Fatal("signature length")
		}
		if err := vk.Verify(signature, []byte("context"), HashRaw, []byte("message")); err != nil {
			t.Fatal(err)
		}
		mu := make([]byte, ExternalMuSize)
		signature, err = sk.Sign(randomness, nil, HashExternalMu, mu)
		if err != nil {
			t.Fatal(err)
		}
		if err := vk.Verify(signature, nil, HashExternalMu, mu); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSigner(t *testing.T) {
	for _, d := range degrees {
		sk, vk := randomKey(t, d)
		var signer crypto.Signer = sk.Signer()
		if !signer.Public().(*VerifyingKey).Equal(vk) {
			t.Fatal("public key")
		}
		signature, err := signer.Sign(nil, []byte("message"), crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if err := vk.Verify(signature, nil, HashRaw, []byte("message")); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte("message"))
		options := &SignerOptions{Hash: crypto.SHA256, Context: []byte("context")}
		signature, err = signer.Sign(rand.Reader, digest[:], options)
		if err != nil {
			t.Fatal(err)
		}
		if err := vk.Verify(signature, []byte("context"), HashSHA256, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := signer.Sign(nil, digest[:], crypto.MD5); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("MD5: %v", err)
		}
	}
}

func TestNegatives(t *testing.T) {
	sk, vk := randomKey(t, Falcon512)
	_, other := randomKey(t, Falcon512)
	var randomness [RandomnessSize]byte
	signature, err := sk.Sign(randomness, nil, HashRaw, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	altered := append(Signature(nil), signature...)
	altered[len(altered)/2] ^= 0x10
	long := make([]byte, ContextSizeMax+1)
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"other message", vk.Verify(signature, nil, HashRaw, []byte("other")), ErrInvalidSignature},
		{"other context", vk.Verify(signature, []byte("x"), HashRaw, []byte("message")), ErrInvalidSignature},
		{"other key", other.Verify(signature, nil, HashRaw, []byte("message")), ErrInvalidSignature},
		{"altered", vk.Verify(altered, nil, HashRaw, []byte("message")), ErrInvalidSignature},
		{"truncated", vk.Verify(signature[1:], nil, HashRaw, []byte("message")), ErrInvalidSignature},
		{"empty", vk.Verify(nil, nil, HashRaw, []byte("message")), ErrInvalidSignature},
		{"long context", vk.Verify(signature, long, HashRaw, []byte("message")), ErrContextTooLong},
		{"hash id", vk.Verify(signature, nil, HashID(0x42), []byte("message")), ErrInvalidArgument},
		{"external mu", vk.Verify(signature, nil, HashExternalMu, []byte("message")), ErrInvalidMessage},
		{"encoded key", Verify(vk.Bytes()[1:], signature, nil, HashRaw, []byte("message")), ErrInvalidVerifyingKey},
	}
	for _, c := range cases {
		if !errors.Is(c.err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, c.err, c.want)
		}
	}
	if _, err := sk.Sign(randomness, long, HashRaw, nil); !errors.Is(err, ErrContextTooLong) {
		t.Errorf("sign long context: %v", err)
	}
	if _, err := sk.Sign(randomness, nil, HashExternalMu, []byte("short")); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("sign external mu: %v", err)
	}
	if _, err := NewSigningKey(sk.Bytes()[1:]); !errors.Is(err, ErrInvalidSigningKey) {
		t.Errorf("short signing key: %v", err)
	}
	bad := sk.Bytes()
	bad[0] ^= 0xff
	if _, err := NewSigningKey(bad); !errors.Is(err, ErrInvalidSigningKey) {
		t.Errorf("bad signing key header: %v", err)
	}
	if _, err := NewVerifyingKey(make([]byte, Falcon512.VerifyingKeySize())); !errors.Is(err, ErrInvalidVerifyingKey) {
		t.Errorf("zero verifying key: %v", err)
	}
	if _, _, err := GenerateKey(Degree(256), [SeedSize]byte{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("degree 256: %v", err)
	}
	if _, _, err := GenerateKeyEncoded(Degree(256), [SeedSize]byte{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("encoded degree 256: %v", err)
	}
	sk.Destroy()
	if _, err := sk.Sign(randomness, nil, HashRaw, nil); !errors.Is(err, ErrNotDecoded) {
		t.Errorf("destroyed key: %v", err)
	}
}

func TestVerifyBatch(t *testing.T) {
	var items []BatchItem
	for _, d := range degrees {
		sk, vk := randomKey(t, d)
		_, other := randomKey(t, d)
		for index := range 4 {
			var randomness [RandomnessSize]byte
			rand.Read(randomness[:])
			context := make([]byte, index)
			message := make([]byte, 10+index)
			signature, err := sk.Sign(randomness, context, HashRaw, message)
			if err != nil {
				t.Fatal(err)
			}
			altered := append(Signature(nil), signature...)
			altered[len(altered)/2] ^= 0x10
			items = append(items,
				BatchItem{vk, signature, context, HashRaw, message},
				BatchItem{vk, altered, context, HashRaw, message},
				BatchItem{other, signature, context, HashRaw, message},
				BatchItem{vk, signature, []byte("wrong"), HashRaw, message},
				BatchItem{vk, signature[1:], context, HashRaw, message},
				BatchItem{vk, signature, context, HashExternalMu, message},
				BatchItem{vk, signature, make([]byte, ContextSizeMax+1), HashRaw, message},
			)
		}
	}
	for len(items) < 300 {
		items = append(items, items...)
	}
	expected := make([]bool, len(items))
	for i, item := range items {
		expected[i] = item.Key.Verify(item.Signature, item.Context, item.HashID, item.Message) == nil
	}
	for _, workers := range []int{0, 1, 2, 7, 64} {
		for _, count := range []int{0, 1, 9, 100, len(items)} {
			results := VerifyBatch(items[:count], workers)
			for i := range count {
				if results[i] != expected[i] {
					t.Fatalf("%d workers, %d items: item %d", workers, count, i)
				}
			}
		}
	}
}

func TestVerifyBatchMissingKey(t *testing.T) {
	sk, vk := randomKey(t, Falcon512)
	var randomness [RandomnessSize]byte
	signature, err := sk.Sign(randomness, nil, HashRaw, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	items := []BatchItem{
		{nil, signature, nil, HashRaw, []byte("message")},
		{&VerifyingKey{}, signature, nil, HashRaw, []byte("message")},
		{vk, signature, nil, HashRaw, []byte("message")},
	}
	for _, workers := range []int{0, 1, math.MaxInt} {
		results := VerifyBatch(items, workers)
		if results[0] || results[1] || !results[2] {
			t.Fatalf("%d workers: %v", workers, results)
		}
	}
}

func TestDestroyed(t *testing.T) {
	sk, _ := randomKey(t, Falcon512)
	signer := sk.Signer()
	if _, err := signer.Sign(nil, []byte("message"), (*SignerOptions)(nil)); err != nil {
		t.Fatalf("nil options: %v", err)
	}
	length := len(sk.Bytes())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			sk.Bytes()
		}
	}()
	sk.Destroy()
	<-done
	if string(sk.Bytes()) != string(make([]byte, length)) {
		t.Fatal("bytes after Destroy")
	}
	defer func() {
		if err, ok := recover().(error); !ok || !errors.Is(err, ErrNotDecoded) {
			t.Fatalf("VerifyingKey after Destroy: %v", err)
		}
	}()
	sk.VerifyingKey()
}
