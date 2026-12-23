package privatedata

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
)

func TestNewHashWritesSHA512(t *testing.T) {
	got := NewHash([]byte("abc"))

	want := sha512.Sum512([]byte("abc"))
	if got.Alg != HashSHA512 {
		t.Fatalf("got alg %d, want %d", got.Alg, HashSHA512)
	}
	if !bytes.Equal(got.Digest, want[:]) {
		t.Fatal("digest isn't the SHA-512 of the data")
	}
}

func TestHashOfPicksTheAlgorithmByCOSEID(t *testing.T) {
	digest384 := sha512.Sum384([]byte("abc"))
	digest512 := sha512.Sum512([]byte("abc"))
	tests := []struct {
		name string
		alg  int64
		want []byte
	}{
		{"SHA-384 is -43", -43, digest384[:]},
		{"SHA-512 is -44", -44, digest512[:]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := HashOf(tt.alg, []byte("abc"))
			if err != nil {
				t.Fatalf("HashOf: %v", err)
			}
			if got.Alg != tt.alg || !bytes.Equal(got.Digest, tt.want) {
				t.Fatalf("got %d/%x, want %d/%x", got.Alg, got.Digest, tt.alg, tt.want)
			}
		})
	}
}

func TestHashOfRejectsUnsupportedAlgorithms(t *testing.T) {
	for _, alg := range []int64{-16, 0, 1, -42, -45} {
		_, err := HashOf(alg, []byte("abc"))
		if !errors.Is(err, ErrHashUnsupportedAlgorithm) {
			t.Fatalf("alg %d: got %v, want %v", alg, err, ErrHashUnsupportedAlgorithm)
		}
	}
}

func TestHashMatchesTheDataItWasMadeFrom(t *testing.T) {
	for _, hash := range bothAlgorithms(t, []byte("abc")) {
		if !hash.Matches([]byte("abc")) {
			t.Fatalf("alg %d doesn't match its own data", hash.Alg)
		}
	}
}

func TestHashDoesNotMatchOtherData(t *testing.T) {
	for _, hash := range bothAlgorithms(t, []byte("abc")) {
		if hash.Matches([]byte("abd")) {
			t.Fatalf("alg %d matches other data", hash.Alg)
		}
	}
}

func TestHashDoesNotMatchWhenTheDigestIsTampered(t *testing.T) {
	hash := NewHash([]byte("abc"))
	hash.Digest[0] ^= 1

	if hash.Matches([]byte("abc")) {
		t.Fatal("tampered hash still matches")
	}
}

func TestHashWithAnUnsupportedAlgorithmMatchesNothing(t *testing.T) {
	hash := Hash{Alg: -16, Digest: make([]byte, 32)}

	if hash.Matches([]byte("abc")) {
		t.Fatal("hash with an unsupported algorithm matched")
	}
}

func TestHashEqual(t *testing.T) {
	a := NewHash([]byte("abc"))
	tests := []struct {
		name  string
		other Hash
		want  bool
	}{
		{"same hash", NewHash([]byte("abc")), true},
		{"other data", NewHash([]byte("abd")), false},
		{"same data, other algorithm", mustHashOf(t, HashSHA384, []byte("abc")), false},
		{"same digest, other algorithm", Hash{Alg: HashSHA384, Digest: a.Digest}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := a.Equal(tt.other); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Same bytes as the Rust client writes, so links and IDs agree across both.
func TestHashBytesIsDeterministicCBOR(t *testing.T) {
	digest384 := sha512.Sum384([]byte("abc"))
	digest512 := sha512.Sum512([]byte("abc"))
	tests := []struct {
		name string
		hash Hash
		want []byte
	}{
		{
			"SHA-384",
			mustHashOf(t, HashSHA384, []byte("abc")),
			append([]byte{0x82, 0x38, 0x2a, 0x58, 48}, digest384[:]...),
		},
		{
			"SHA-512",
			mustHashOf(t, HashSHA512, []byte("abc")),
			append([]byte{0x82, 0x38, 0x2b, 0x58, 64}, digest512[:]...),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.hash.Bytes(); !bytes.Equal(got, tt.want) {
				t.Fatalf("got %x, want %x", got, tt.want)
			}
		})
	}
}

func TestParseHashRoundTripsBytes(t *testing.T) {
	for _, hash := range bothAlgorithms(t, []byte("abc")) {
		got, err := ParseHash(hash.Bytes())
		if err != nil {
			t.Fatalf("alg %d: ParseHash: %v", hash.Alg, err)
		}
		if !got.Equal(hash) {
			t.Fatalf("alg %d: got %x, want %x", hash.Alg, got.Bytes(), hash.Bytes())
		}
	}
}

func TestParseHashRejectsUnsupportedAlgorithms(t *testing.T) {
	_, err := ParseHash(cborHash(t, -16, make([]byte, 32)))

	if !errors.Is(err, ErrHashUnsupportedAlgorithm) {
		t.Fatalf("got %v, want %v", err, ErrHashUnsupportedAlgorithm)
	}
}

func TestParseHashRejectsAnythingElse(t *testing.T) {
	digest := sha512.Sum512([]byte("abc"))
	valid := cborHash(t, HashSHA512, digest[:])
	tests := []struct {
		name  string
		bytes []byte
	}{
		{"empty", nil},
		{"garbage", []byte("not cbor")},
		{"bare digest", digest[:]},
		{"not an array", mustMarshal(t, map[string]any{"alg": HashSHA512})},
		{"one element", mustMarshal(t, []any{HashSHA512})},
		{"three elements", mustMarshal(t, []any{HashSHA512, digest[:], 0})},
		{"alg as text", mustMarshal(t, []any{"-44", digest[:]})},
		{"digest as text", mustMarshal(t, []any{HashSHA512, "not bytes"})},
		// The Rust client never writes this, so there's no reason to accept it.
		{"digest as a list of numbers", mustMarshal(t, []any{HashSHA512, numbers(digest[:])})},
		{"SHA-512 alg, SHA-384 length", cborHash(t, HashSHA512, digest[:48])},
		{"SHA-384 alg, SHA-512 length", cborHash(t, HashSHA384, digest[:])},
		{"empty digest", cborHash(t, HashSHA512, []byte{})},
		{"trailing bytes", append(append([]byte{}, valid...), 0x00)},
		// Same hash, other bytes: would give one hash two IDs.
		{"alg not in shortest form", append([]byte{0x82, 0x39, 0x00, 0x2b, 0x58, 64}, digest[:]...)},
		{"digest length not in shortest form", append([]byte{0x82, 0x38, 0x2b, 0x59, 0x00, 64}, digest[:]...)},
		{"indefinite-length array", append(append([]byte{0x9f}, valid[1:]...), 0xff)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseHash(tt.bytes)
			if !errors.Is(err, ErrHashInvalid) {
				t.Fatalf("got %v, want %v", err, ErrHashInvalid)
			}
		})
	}
}

// Text form for URLs and JSON: the CBOR bytes in base64url, no padding.
func TestHashStringIsBase64URLOfTheBytes(t *testing.T) {
	for _, hash := range bothAlgorithms(t, []byte("abc")) {
		want := base64.RawURLEncoding.EncodeToString(hash.Bytes())
		if got := hash.String(); got != want {
			t.Fatalf("alg %d: got %q, want %q", hash.Alg, got, want)
		}
	}
}

func TestParseHashStringRoundTripsString(t *testing.T) {
	for _, hash := range bothAlgorithms(t, []byte("abc")) {
		got, err := ParseHashString(hash.String())
		if err != nil {
			t.Fatalf("alg %d: ParseHashString: %v", hash.Alg, err)
		}
		if !got.Equal(hash) {
			t.Fatalf("alg %d: got %q, want %q", hash.Alg, got, hash)
		}
	}
}

func TestParseHashStringRejectsAnythingElse(t *testing.T) {
	hash := NewHash([]byte("abc"))
	text := hash.String()
	tests := []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"padded", base64.URLEncoding.EncodeToString(mustHashOf(t, HashSHA384, []byte("abc")).Bytes())},
		{"standard base64", base64.RawStdEncoding.EncodeToString(bytesWithStdOnlyChars(t))},
		{"hex", "82382b5840"},
		{"truncated", text[:len(text)-1]},
		{"with spaces", " " + text},
		{"not base64", "!!!!"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseHashString(tt.text)
			if !errors.Is(err, ErrHashInvalid) {
				t.Fatalf("got %v, want %v", err, ErrHashInvalid)
			}
		})
	}
}

func TestParseHashStringRejectsUnsupportedAlgorithms(t *testing.T) {
	text := base64.RawURLEncoding.EncodeToString(cborHash(t, -16, make([]byte, 32)))

	_, err := ParseHashString(text)

	if !errors.Is(err, ErrHashUnsupportedAlgorithm) {
		t.Fatalf("got %v, want %v", err, ErrHashUnsupportedAlgorithm)
	}
}

// As a field, like a step's prev: it has to be the same [alg, bstr] pair.
func TestHashAsACBORFieldUsesTheSameBytes(t *testing.T) {
	hash := NewHash([]byte("abc"))

	got := mustMarshal(t, withPrev{Prev: &hash})

	want := mustMarshal(t, map[string]cbor.RawMessage{"prev": hash.Bytes()})
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestHashAsACBORFieldRoundTrips(t *testing.T) {
	hash := mustHashOf(t, HashSHA384, []byte("abc"))

	var decoded withPrev
	if err := cbor.Unmarshal(mustMarshal(t, withPrev{Prev: &hash}), &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if decoded.Prev == nil || !decoded.Prev.Equal(hash) {
		t.Fatalf("got %v, want %v", decoded.Prev, hash)
	}
}

func TestHashAsACBORFieldRejectsUnsupportedAlgorithms(t *testing.T) {
	data := mustMarshal(t, map[string]cbor.RawMessage{
		"prev": cborHash(t, -16, make([]byte, 32)),
	})

	var decoded withPrev
	err := cbor.Unmarshal(data, &decoded)

	if !errors.Is(err, ErrHashUnsupportedAlgorithm) {
		t.Fatalf("got %v, want %v", err, ErrHashUnsupportedAlgorithm)
	}
}

// In JSON, like the example server's readable dump, a hash is its text form.
func TestHashInJSONIsItsString(t *testing.T) {
	hash := NewHash([]byte("abc"))

	got, err := json.Marshal(withPrev{Prev: &hash})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	want := `{"Prev":"` + hash.String() + `"}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestHashInJSONRoundTrips(t *testing.T) {
	hash := mustHashOf(t, HashSHA384, []byte("abc"))
	data, err := json.Marshal(withPrev{Prev: &hash})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var decoded withPrev
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if decoded.Prev == nil || !decoded.Prev.Equal(hash) {
		t.Fatalf("got %v, want %v", decoded.Prev, hash)
	}
}

func TestHashInJSONRejectsAnInvalidString(t *testing.T) {
	var decoded withPrev
	err := json.Unmarshal([]byte(`{"Prev":"not a hash"}`), &decoded)

	if !errors.Is(err, ErrHashInvalid) {
		t.Fatalf("got %v, want %v", err, ErrHashInvalid)
	}
}

func TestMapErrorMapsHashErrors(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{ErrHashInvalid, http.StatusBadRequest, "hash_invalid"},
		{ErrHashUnsupportedAlgorithm, http.StatusBadRequest, "hash_unsupported_algorithm"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			status, code := MapError(tt.err)
			if status != tt.status || code != tt.code {
				t.Fatalf("got %d %q, want %d %q", status, code, tt.status, tt.code)
			}
		})
	}
}

type withPrev struct {
	Prev *Hash `cbor:"prev"`
}

func bothAlgorithms(t testing.TB, data []byte) []Hash {
	t.Helper()
	return []Hash{
		mustHashOf(t, HashSHA384, data),
		mustHashOf(t, HashSHA512, data),
	}
}

func mustHashOf(t testing.TB, alg int64, data []byte) Hash {
	t.Helper()
	hash, err := HashOf(alg, data)
	if err != nil {
		t.Fatalf("HashOf: %v", err)
	}
	return hash
}

// cborHash writes [alg, digest] without the Hash type, so tests can make
// pairs it would refuse.
func cborHash(t testing.TB, alg int64, digest []byte) []byte {
	t.Helper()
	return mustMarshal(t, []any{alg, digest})
}

func mustMarshal(t testing.TB, value any) []byte {
	t.Helper()
	data, err := cbor.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return data
}

func numbers(data []byte) []int {
	out := make([]int, len(data))
	for i, b := range data {
		out[i] = int(b)
	}
	return out
}

// bytesWithStdOnlyChars returns a valid hash's bytes whose standard base64 has
// '+' or '/', which base64url doesn't use.
func bytesWithStdOnlyChars(t testing.TB) []byte {
	t.Helper()
	for i := range 1000 {
		data := NewHash([]byte{byte(i), byte(i >> 8)}).Bytes()
		if strings.ContainsAny(base64.RawStdEncoding.EncodeToString(data), "+/") {
			return data
		}
	}
	t.Fatal("no hash with '+' or '/' in its standard base64")
	return nil
}
