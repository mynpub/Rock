package consensus

import (
	"bytes"
	"testing"
)

func TestCoinbaseHeightPushCannotUseNonminimalEncoding(t *testing.T) {
	tests := []struct {
		height uint64
		data   []byte
	}{
		{0, []byte{1, 0}},
		{1, []byte{1, 1}},
		{16, []byte{1, 16}},
		{17, []byte{2, 17, 0}},
		{128, []byte{1, 128}},
	}
	for _, tt := range tests {
		if bytes.HasPrefix(tt.data, HeightPrefix(tt.height)) {
			t.Fatalf("nonminimal push %x accepted for %d", tt.data, tt.height)
		}
	}
}
