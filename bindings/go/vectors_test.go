package falcon

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	vectorsPerDegree = 10
	bulkSignatures   = 64
)

var degrees = []Degree{Falcon512, Falcon1024}

func logn(d Degree) byte { return byte(d.logn()) }

func readVector(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func rows(t testing.TB, name string, d Degree) [][]string {
	var selected [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(readVector(t, name))), "\n") {
		fields := strings.Fields(line)
		if fields[0] == strconv.Itoa(int(logn(d))) {
			selected = append(selected, fields)
		}
	}
	return selected
}

func shake(length int, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	for _, part := range parts {
		h.Write(part)
	}
	output := make([]byte, length)
	h.Read(output)
	return output
}

func knownAnswerStream(d Degree, index int) []byte {
	return shake(SeedSize+RandomnessSize, []byte{logn(d)}, binary.LittleEndian.AppendUint32(nil, uint32(index)))
}

func knownAnswerMessage(index int) (HashID, []byte) {
	if index%2 == 0 {
		return HashRaw, []byte("message")
	}
	digest := sha3.Sum256([]byte("message"))
	return HashSHA3_256, digest[:]
}

// tail is item index of degree d in a file of known answers concatenated for logn 2 to 10: the
// two supported degrees come last.
func tail(file []byte, d Degree, index int, size func(Degree) int) []byte {
	end := len(file)
	if d == Falcon512 {
		end -= vectorsPerDegree * size(Falcon1024)
	}
	start := end - (vectorsPerDegree-index)*size(d)
	return file[start : start+size(d)]
}

func generate(t testing.TB, seed []byte, d Degree) (*SigningKey, *VerifyingKey) {
	t.Helper()
	sk, vk, err := GenerateKey(d, [SeedSize]byte(seed))
	if err != nil {
		t.Fatal(err)
	}
	return sk, vk
}

func sign(t testing.TB, key *SigningKey, randomness, context []byte, hashID HashID, message []byte) Signature {
	t.Helper()
	signature, err := key.Sign([RandomnessSize]byte(randomness), context, hashID, message)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestKeygenVectors(t *testing.T) {
	for _, d := range degrees {
		for _, row := range rows(t, "keygen.txt", d) {
			index, _ := strconv.Atoi(row[1])
			sk, vk := generate(t, knownAnswerStream(d, index)[:SeedSize], d)
			if hex.EncodeToString(sk.Bytes()) != row[2] || hex.EncodeToString(vk.Bytes()) != row[3] {
				t.Fatalf("keygen %d %d", d, index)
			}
			signingKey, verifyingKey, err := GenerateKeyEncoded(d, [SeedSize]byte(knownAnswerStream(d, index)[:SeedSize]))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(signingKey) != row[2] || hex.EncodeToString(verifyingKey) != row[3] {
				t.Fatalf("encoded keygen %d %d", d, index)
			}
		}
	}
}

func TestVerifyVectors(t *testing.T) {
	for _, d := range degrees {
		for _, row := range rows(t, "verify.txt", d) {
			index, _ := strconv.Atoi(row[1])
			key, _ := hex.DecodeString(row[2])
			signature, _ := hex.DecodeString(row[3])
			hashID, message := knownAnswerMessage(index)
			vk, err := NewVerifyingKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if err := vk.Verify(signature, []byte("domain"), hashID, message); err != nil {
				t.Fatalf("verify %d %d: %v", d, index, err)
			}
			if err := Verify(key, signature, []byte("domain"), hashID, message); err != nil {
				t.Fatalf("verify encoded %d %d: %v", d, index, err)
			}
			if err := vk.Verify(signature, []byte("domain"), hashID, []byte("other")); err != ErrInvalidSignature {
				t.Fatalf("other message %d %d: %v", d, index, err)
			}
		}
	}
}

func TestKnownAnswers(t *testing.T) {
	signingKeys := readVector(t, "signing_keys.bin")
	signatures := readVector(t, "kat_signatures.bin")
	extras := readVector(t, "extra_signatures.bin")
	for _, d := range degrees {
		if testing.Short() && d == Falcon1024 {
			continue
		}
		for _, row := range rows(t, "kat.txt", d) {
			index, _ := strconv.Atoi(row[1])
			stream := knownAnswerStream(d, index)
			sk, vk := generate(t, stream[:SeedSize], d)
			if !bytes.Equal(sk.Bytes(), tail(signingKeys, d, index, Degree.SigningKeySize)) {
				t.Fatalf("signing key %d %d", d, index)
			}
			hashID, message := knownAnswerMessage(index)
			signature := sign(t, sk, stream[SeedSize:], []byte("domain"), hashID, message)
			if !bytes.Equal(signature, tail(signatures, d, index, Degree.SignatureSize)) {
				t.Fatalf("signature %d %d", d, index)
			}
			digest := sha3.New256()
			digest.Write(sk.Bytes())
			digest.Write(vk.Bytes())
			digest.Write(signature)
			if hex.EncodeToString(digest.Sum(nil)) != row[2] {
				t.Fatalf("digest %d %d", d, index)
			}
			if !bytes.Equal(extraSignature(t, sk, index), tail(extras, d, index, Degree.SignatureSize)) {
				t.Fatalf("extra signature %d %d", d, index)
			}
		}
	}
}

func extraSignature(t testing.TB, key *SigningKey, index int) Signature {
	contextLength := index * 28
	messageLength := 1 + index*100 + int(logn(key.Degree()))
	stream := shake(RandomnessSize+contextLength+messageLength, []byte("extra"), []byte{logn(key.Degree()), byte(index)})
	randomness, context, message := stream[:RandomnessSize], stream[RandomnessSize:RandomnessSize+contextLength], stream[RandomnessSize+contextLength:]
	if index%3 == 1 {
		digest := sha3.Sum256(message)
		return sign(t, key, randomness, context, HashSHA3_256, digest[:])
	}
	return sign(t, key, randomness, context, HashRaw, message)
}

func TestBulk(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk signatures in -short mode")
	}
	for _, d := range degrees {
		sk, _ := generate(t, knownAnswerStream(d, 0)[:SeedSize], d)
		all := sha3.New256()
		for counter := range uint32(bulkSignatures) {
			counterBytes := binary.LittleEndian.AppendUint32(nil, counter)
			randomness := shake(RandomnessSize, []byte("bulk"), []byte{logn(d)}, counterBytes)
			message := append([]byte("bulk message "), counterBytes...)
			all.Write(sign(t, sk, randomness, nil, HashRaw, message))
		}
		if hex.EncodeToString(all.Sum(nil)) != rows(t, "bulk.txt", d)[0][1] {
			t.Fatalf("bulk %d", d)
		}
	}
}
