//go:build falcon_external

package fndsa

// #cgo LDFLAGS: -lfndsa
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
