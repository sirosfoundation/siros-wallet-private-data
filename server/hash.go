package server

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"fmt"

	cbor "github.com/fxamacker/cbor/v2"
)

// COSE hash algorithm IDs (RFC 9054).
const (
	HashSHA384 int64 = -43
	HashSHA512 int64 = -44
)

// hashEncMode writes deterministic CBOR (RFC 8949 §4.2.1), so one hash has one
// byte form.
var hashEncMode, _ = cbor.CoreDetEncOptions().EncMode()

// Hash is a digest together with the algorithm that made it. On the wire it's
// the CBOR pair [alg, digest].
type Hash struct {
	Alg    int64
	Digest []byte
}

type hashPair struct {
	_      struct{} `cbor:",toarray"`
	Alg    int64
	Digest []byte
}

// Writers use this one. Readers accept any supported algorithm, so it can
// change without breaking stored hashes.
func NewHash(data []byte) Hash {
	digest := sha512.Sum512(data)

	return Hash{Alg: HashSHA512, Digest: digest[:]}
}

func HashOf(alg int64, data []byte) (Hash, error) {
	switch alg {
	case HashSHA384:
		digest := sha512.Sum384(data)
		return Hash{Alg: alg, Digest: digest[:]}, nil
	case HashSHA512:
		digest := sha512.Sum512(data)
		return Hash{Alg: alg, Digest: digest[:]}, nil
	default:
		return Hash{}, fmt.Errorf("%w: %d", ErrHashUnsupportedAlgorithm, alg)
	}
}

// Only the deterministic encoding is accepted, so a hash can't be written two
// ways.
func ParseHash(data []byte) (Hash, error) {
	var pair hashPair
	if err := cbor.Unmarshal(data, &pair); err != nil {
		return Hash{}, ErrHashInvalid
	}

	hash := Hash{Alg: pair.Alg, Digest: pair.Digest}
	if !bytes.Equal(hash.Bytes(), data) {
		return Hash{}, ErrHashInvalid
	}

	size, err := hashSize(hash.Alg)
	if err != nil {
		return Hash{}, err
	}
	if len(hash.Digest) != size {
		return Hash{}, ErrHashInvalid
	}

	return hash, nil
}

func ParseHashString(text string) (Hash, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return Hash{}, ErrHashInvalid
	}

	return ParseHash(data)
}

func (h Hash) Matches(data []byte) bool {
	computed, err := HashOf(h.Alg, data)
	if err != nil {
		return false
	}

	return h.Equal(computed)
}

func (h Hash) Equal(other Hash) bool {
	return h.Alg == other.Alg && bytes.Equal(h.Digest, other.Digest)
}

func (h Hash) Bytes() []byte {
	// can't fail: an int and a byte string always encode
	data, _ := hashEncMode.Marshal(hashPair{Alg: h.Alg, Digest: h.Digest})

	return data
}

func (h Hash) String() string {
	return base64.RawURLEncoding.EncodeToString(h.Bytes())
}

func (h Hash) MarshalCBOR() ([]byte, error) {
	return h.Bytes(), nil
}

func (h *Hash) UnmarshalCBOR(data []byte) error {
	parsed, err := ParseHash(data)
	if err != nil {
		return err
	}
	*h = parsed
	return nil
}

func (h Hash) MarshalText() ([]byte, error) {
	return []byte(h.String()), nil
}

func (h *Hash) UnmarshalText(text []byte) error {
	parsed, err := ParseHashString(string(text))
	if err != nil {
		return err
	}
	*h = parsed
	return nil
}

func hashSize(alg int64) (int, error) {
	switch alg {
	case HashSHA384:
		return sha512.Size384, nil
	case HashSHA512:
		return sha512.Size, nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrHashUnsupportedAlgorithm, alg)
	}
}
