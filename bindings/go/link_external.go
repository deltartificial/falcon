//go:build falcon_external

package falcon

// #cgo LDFLAGS: -lfalcon
// #cgo linux LDFLAGS: -lm -lpthread
import "C"
