package falcon

import (
	"strconv"
	"testing"
)

func BenchmarkGenerateKey(b *testing.B) {
	for _, d := range degrees {
		b.Run(strconv.Itoa(int(d)), func(b *testing.B) {
			for b.Loop() {
				if _, _, err := GenerateKey(d, [SeedSize]byte{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	for _, d := range degrees {
		sk, _ := generate(b, make([]byte, SeedSize), d)
		b.Run(strconv.Itoa(int(d)), func(b *testing.B) {
			for b.Loop() {
				if _, err := sk.Sign([RandomnessSize]byte{}, nil, HashRaw, []byte("message")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, d := range degrees {
		sk, vk := generate(b, make([]byte, SeedSize), d)
		signature := sign(b, sk, make([]byte, RandomnessSize), nil, HashRaw, []byte("message"))
		b.Run(strconv.Itoa(int(d)), func(b *testing.B) {
			for b.Loop() {
				if err := vk.Verify(signature, nil, HashRaw, []byte("message")); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerifyBatch(b *testing.B) {
	sk, vk := generate(b, make([]byte, SeedSize), Falcon512)
	signature := sign(b, sk, make([]byte, RandomnessSize), nil, HashRaw, []byte("message"))
	items := make([]BatchItem, 1024)
	for i := range items {
		items[i] = BatchItem{Key: vk, Signature: signature, HashID: HashRaw, Message: []byte("message")}
	}
	b.Run("512x1024", func(b *testing.B) {
		for b.Loop() {
			VerifyBatch(items, 0)
		}
	})
}
