package main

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

const randomXSeed = "rock-testnet-v1"

type RandomX struct {
	mu    sync.Mutex
	cache *C.randomx_cache
	vm    *C.randomx_vm
}

func NewRandomX() (*RandomX, error) {
	seed := []byte(randomXSeed)
	cache := C.randomx_alloc_cache(C.RANDOMX_FLAG_DEFAULT)
	if cache == nil {
		return nil, errors.New("allocate RandomX cache")
	}
	C.randomx_init_cache(cache, unsafe.Pointer(&seed[0]), C.size_t(len(seed)))

	vm := C.randomx_create_vm(C.RANDOMX_FLAG_DEFAULT, cache, nil)
	if vm == nil {
		C.randomx_release_cache(cache)
		return nil, errors.New("create RandomX VM")
	}
	return &RandomX{cache: cache, vm: vm}, nil
}

func (r *RandomX) Hash(input []byte) [32]byte {
	var hash [32]byte
	r.mu.Lock()
	defer r.mu.Unlock()
	C.randomx_calculate_hash(r.vm, unsafe.Pointer(&input[0]), C.size_t(len(input)), unsafe.Pointer(&hash[0]))
	runtime.KeepAlive(input)
	return hash
}

func (r *RandomX) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	C.randomx_destroy_vm(r.vm)
	C.randomx_release_cache(r.cache)
	r.vm = nil
	r.cache = nil
}
