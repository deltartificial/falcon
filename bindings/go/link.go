//go:build !falcon_external

package falcon

//go:generate go run zigbuild.go

// #cgo CFLAGS: -I${SRCDIR}/../../include
// #cgo LDFLAGS: ${SRCDIR}/../../zig-out/lib/libfalcon.a
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
