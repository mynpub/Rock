package consensus

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	BlockVersion   = uint32(1)
	HeaderByteSize = 84
)

type Header struct {
	Version      uint32
	PreviousHash [32]byte
	MerkleRoot   [32]byte
	Timestamp    uint64
	Bits         uint32
	Nonce        uint32
}

func EncodeHeader(header Header) ([HeaderByteSize]byte, error) {
	var data [HeaderByteSize]byte
	if header.Version != BlockVersion {
		return data, errors.New("unknown block version")
	}
	if _, err := Target(header.Bits); err != nil {
		return data, err
	}
	binary.LittleEndian.PutUint32(data[0:4], header.Version)
	copy(data[4:36], header.PreviousHash[:])
	copy(data[36:68], header.MerkleRoot[:])
	binary.LittleEndian.PutUint64(data[68:76], header.Timestamp)
	binary.LittleEndian.PutUint32(data[76:80], header.Bits)
	binary.LittleEndian.PutUint32(data[80:84], header.Nonce)
	return data, nil
}

func DecodeHeader(data []byte) (Header, error) {
	var header Header
	if len(data) != HeaderByteSize {
		return header, errors.New("invalid header length")
	}
	header.Version = binary.LittleEndian.Uint32(data[0:4])
	copy(header.PreviousHash[:], data[4:36])
	copy(header.MerkleRoot[:], data[36:68])
	header.Timestamp = binary.LittleEndian.Uint64(data[68:76])
	header.Bits = binary.LittleEndian.Uint32(data[76:80])
	header.Nonce = binary.LittleEndian.Uint32(data[80:84])
	if _, err := EncodeHeader(header); err != nil {
		return header, err
	}
	return header, nil
}

// GenesisKey hashes the encoded genesis header with its nonce zeroed. Any
// change to other header fields, including its Merkle root, changes the key.
func GenesisKey(header Header) ([32]byte, error) {
	var zero [32]byte
	header.Nonce = 0
	encoded, err := EncodeHeader(header)
	if err != nil {
		return zero, err
	}
	first := sha256.Sum256(encoded[:])
	return sha256.Sum256(first[:]), nil
}
