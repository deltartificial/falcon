//go:build ignore

// Runs zig build -Doptimize=ReleaseFast at the repository root, for go generate.
// FALCON_ZIG: the zig binary (default zig); FALCON_ZIG_JOBS: passed to zig as -j<N>.
package main

import (
	"os"
	"os/exec"
)

func main() {
	zig := os.Getenv("FALCON_ZIG")
	if zig == "" {
		zig = "zig"
	}
	arguments := []string{"build", "-Doptimize=ReleaseFast"}
	if jobs := os.Getenv("FALCON_ZIG_JOBS"); jobs != "" {
		arguments = append(arguments, "-j"+jobs)
	}
	command := exec.Command(zig, arguments...)
	command.Dir = "../.."
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		os.Stderr.WriteString("zig build: " + err.Error() + "\n")
		os.Exit(1)
	}
}
