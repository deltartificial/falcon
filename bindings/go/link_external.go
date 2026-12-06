//go:build falcon_external

package fndsa

// #cgo LDFLAGS: -lfn_dsa
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
