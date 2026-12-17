package rxhash

import "testing"

func TestHashKeyRotationAndClose(t *testing.T) {
	hasher, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer hasher.Close()
	key1, key2 := [32]byte{1}, [32]byte{2}
	input := [84]byte{3}
	first, err := hasher.Hash(key1, input)
	if err != nil {
		t.Fatal(err)
	}
	other, err := hasher.Hash(key2, input)
	if err != nil || other == first {
		t.Fatalf("key change did not change hash: %x %v", other, err)
	}
	again, err := hasher.Hash(key1, input)
	if err != nil || again != first {
		t.Fatalf("key rotation was not reproducible: %x %v", again, err)
	}
	hasher.Close()
	if _, err := hasher.Hash(key1, input); err == nil {
		t.Fatal("closed hasher accepted work")
	}
}
