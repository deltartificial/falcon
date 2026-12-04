//go:build !falcon_external

package falcon

//go:generate zig build --build-file ../../build.zig -Doptimize=ReleaseFast

// #cgo CFLAGS: -I${SRCDIR}/../../include
// #cgo LDFLAGS: ${SRCDIR}/../../zig-out/lib/libfalcon.a
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
