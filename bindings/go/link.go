//go:build !falcon_external

package fndsa

//go:generate go run zigbuild.go

// #cgo CFLAGS: -I${SRCDIR}/../../include
// #cgo LDFLAGS: ${SRCDIR}/../../zig-out/lib/libfn_dsa.a
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
