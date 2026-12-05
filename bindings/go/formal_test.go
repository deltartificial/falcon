package falcon

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// TestFormalVectors checks every verdict of the conformance vectors of the Lean model
// (vectors/formal, see vectors/README.md) for Falcon-512 and Falcon-1024: Verify with the encoded
// key and, for a key that decodes, VerifyingKey.Verify; an error is a rejection.
func TestFormalVectors(t *testing.T) {
	for _, d := range degrees {
		text := strings.TrimSpace(string(readVector(t, fmt.Sprintf("formal/logn%d.txt", logn(d)))))
		accepted, rejected := 0, 0
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Split(line, " ")
			if len(fields) != 10 {
				t.Fatalf("bad line %q", line)
			}
			bytes := make([][]byte, 4)
			for i, field := range fields[6:] {
				if field != "-" {
					decoded, err := hex.DecodeString(field)
					if err != nil {
						t.Fatal(err)
					}
					bytes[i] = decoded
				}
			}
			code, err := strconv.ParseUint(fields[5], 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			key, signature, context, message := bytes[0], bytes[1], bytes[2], bytes[3]
			expected := fields[1] == "accept"
			if got := Verify(key, signature, context, HashID(code), message) == nil; got != expected {
				t.Errorf("logn %d %s: Verify = %v, want %v", logn(d), fields[0], got, expected)
			}
			if decoded, err := NewVerifyingKey(key); err == nil {
				if got := decoded.Verify(signature, context, HashID(code), message) == nil; got != expected {
					t.Errorf("logn %d %s: VerifyingKey.Verify = %v, want %v", logn(d), fields[0], got, expected)
				}
			}
			if expected {
				accepted++
			} else {
				rejected++
			}
		}
		if accepted == 0 || rejected == 0 {
			t.Fatalf("logn %d: %d accepted, %d rejected", logn(d), accepted, rejected)
		}
		t.Logf("logn %d: %d accepted, %d rejected", logn(d), accepted, rejected)
	}
}
