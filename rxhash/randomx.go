// Package rxhash wraps the official RandomX library in light mode.
package rxhash

/*
#cgo LDFLAGS: -lrandomx -lstdc++ -lm -pthread
#include <randomx.h>
*/
import "C"

import (
	"errors"
	"runtime"
	"sync"
	"unsafe"
)

type Hasher struct {
	mu    sync.Mutex
	key   [32]byte
	ready bool
	cache *C.randomx_cache
	vm    *C.randomx_vm
}

func New() (*Hasher, error) {
	flags := C.randomx_get_flags()
	cache := C.randomx_alloc_cache(flags)
	if cache == nil {
		return nil, errors.New("allocate RandomX cache")
	}
	return &Hasher{cache: cache}, nil
}

func (h *Hasher) Hash(key [32]byte, input [84]byte) ([32]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var hash [32]byte
	if h.cache == nil {
		return hash, errors.New("RandomX hasher is closed")
	}
	if !h.ready || h.key != key {
		C.randomx_init_cache(h.cache, unsafe.Pointer(&key[0]), C.size_t(len(key)))
		if h.vm == nil {
			h.vm = C.randomx_create_vm(C.randomx_get_flags(), h.cache, nil)
			if h.vm == nil {
				return hash, errors.New("create RandomX VM")
			}
		} else {
			C.randomx_vm_set_cache(h.vm, h.cache)
		}
		h.key, h.ready = key, true
	}
	C.randomx_calculate_hash(h.vm, unsafe.Pointer(&input[0]), C.size_t(len(input)), unsafe.Pointer(&hash[0]))
	runtime.KeepAlive(input)
	return hash, nil
}

func (h *Hasher) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vm != nil {
		C.randomx_destroy_vm(h.vm)
		h.vm = nil
	}
	if h.cache != nil {
		C.randomx_release_cache(h.cache)
		h.cache = nil
	}
	h.ready = false
}
