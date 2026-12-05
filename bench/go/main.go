// The Go harness of docs/BENCH.md: the cgo package of bindings/go. Key generation returns the
// encoded keys (GenerateKeyEncoded).
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"

	falcon "github.com/deltartificial/falcon/bindings/go"
)

const (
	keygenBatch = 1
	signBatch   = 16
	verifyBatch = 128
	batchItems  = 512
)

var message = []byte("message")

type config struct {
	degrees    []falcon.Degree
	iterations int
	warmup     int
	threads    int
}

func fail(what string) {
	fmt.Fprintln(os.Stderr, "bench-go:", what)
	os.Exit(1)
}

func parse() config {
	c := config{degrees: []falcon.Degree{falcon.Falcon512, falcon.Falcon1024}, iterations: 30, warmup: 3}
	arguments := os.Args[1:]
	for i := 0; i < len(arguments); i += 2 {
		if i+1 >= len(arguments) {
			fail("missing argument value")
		}
		name, value := arguments[i], arguments[i+1]
		number := func() int {
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				fail("bad number for " + name)
			}
			return n
		}
		switch name {
		case "--params":
			switch value {
			case "512":
				c.degrees = []falcon.Degree{falcon.Falcon512}
			case "1024":
				c.degrees = []falcon.Degree{falcon.Falcon1024}
			case "all":
			default:
				fail("--params is 512, 1024 or all")
			}
		case "--iterations":
			c.iterations = number()
		case "--warmup":
			c.warmup = number()
		case "--threads":
			c.threads = number()
		default:
			fail("unknown argument " + name)
		}
	}
	if c.iterations < 1 {
		fail("--iterations is at least 1")
	}
	return c
}

func counterBytes(size int, counter uint64) []byte {
	bytes := make([]byte, size)
	binary.LittleEndian.PutUint64(bytes, counter)
	return bytes
}

func fnv1a(bytes []byte) uint32 {
	state := uint32(0x811c9dc5)
	for _, b := range bytes {
		state = (state ^ uint32(b)) * 0x01000193
	}
	return state
}

func emit(c config, op string, logn, batch, threads int, samples []int64, check string) {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	n := len(samples)
	middle := float64(samples[n/2])
	if n%2 == 0 {
		middle = (float64(samples[n/2-1]) + float64(samples[n/2])) / 2
	}
	median := middle / float64(batch)
	minimum := float64(samples[0]) / float64(batch)
	extra := ""
	if check != "" {
		extra = fmt.Sprintf(`,"check":"%s"`, check)
	}
	fmt.Printf(`{"lang":"go","op":"%s","logn":%d,"iterations":%d,"batch":%d,"threads":%d,"median_ns":%.1f,"min_ns":%.1f,"ops_per_s":%.1f%s}`+"\n",
		op, logn, c.iterations, batch, threads, median, minimum, 1e9/median, extra)
}

func sample(c config, body func() int64) []int64 {
	samples := make([]int64, 0, c.iterations)
	for i := 0; i < c.warmup+c.iterations; i++ {
		elapsed := body()
		if i >= c.warmup {
			samples = append(samples, elapsed)
		}
	}
	return samples
}

func must(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func run(c config, degree falcon.Degree) {
	logn := 9
	if degree == falcon.Falcon1024 {
		logn = 10
	}
	var seed [falcon.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	signingKey, verifyingKey, err := falcon.GenerateKey(degree, seed)
	must(err)
	var randomness [falcon.RandomnessSize]byte
	reference, err := signingKey.Sign(randomness, nil, falcon.HashRaw, message)
	must(err)
	must(verifyingKey.Verify(reference, nil, falcon.HashRaw, message))

	counter := uint64(0)
	emit(c, "keygen", logn, keygenBatch, 1, sample(c, func() int64 {
		start := time.Now()
		for range keygenBatch {
			var keySeed [falcon.SeedSize]byte
			binary.LittleEndian.PutUint64(keySeed[:], counter)
			_, _, err := falcon.GenerateKeyEncoded(degree, keySeed)
			must(err)
			counter++
		}
		return time.Since(start).Nanoseconds()
	}), "")

	counter = 0
	emit(c, "sign", logn, signBatch, 1, sample(c, func() int64 {
		var last falcon.Signature
		start := time.Now()
		for range signBatch {
			var randomness [falcon.RandomnessSize]byte
			binary.LittleEndian.PutUint64(randomness[:], counter)
			signature, err := signingKey.Sign(randomness, nil, falcon.HashRaw, message)
			must(err)
			last = signature
			counter++
		}
		elapsed := time.Since(start).Nanoseconds()
		must(verifyingKey.Verify(last, nil, falcon.HashRaw, message))
		return elapsed
	}), fmt.Sprintf("%08x", fnv1a(reference)))

	emit(c, "verify", logn, verifyBatch, 1, sample(c, func() int64 {
		start := time.Now()
		for range verifyBatch {
			must(verifyingKey.Verify(reference, nil, falcon.HashRaw, message))
		}
		return time.Since(start).Nanoseconds()
	}), "")

	items := make([]falcon.BatchItem, batchItems)
	for i := range items {
		itemMessage := counterBytes(8, uint64(i))
		var randomness [falcon.RandomnessSize]byte
		binary.LittleEndian.PutUint64(randomness[:], uint64(i))
		signature, err := signingKey.Sign(randomness, nil, falcon.HashRaw, itemMessage)
		must(err)
		items[i] = falcon.BatchItem{Key: verifyingKey, Signature: signature, HashID: falcon.HashRaw, Message: itemMessage}
	}
	emit(c, "batch-verify", logn, batchItems, c.threads, sample(c, func() int64 {
		start := time.Now()
		results := falcon.VerifyBatch(items, c.threads)
		elapsed := time.Since(start).Nanoseconds()
		for _, valid := range results {
			if !valid {
				fail("a batch item failed")
			}
		}
		return elapsed
	}), "")
}

func main() {
	c := parse()
	for _, degree := range c.degrees {
		run(c, degree)
	}
}
