package privatedata

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	cose "github.com/veraison/go-cose"
)

// COSE curves the server doesn't allow, for building keys it must refuse.
const (
	coseCurveP256 int64 = 1
	coseCurveP521 int64 = 3
)

func TestCheckTyp(t *testing.T) {
	cases := []struct {
		name string
		typ  any // nil leaves the typ out
		want error
	}{
		{"exact match", TypStepV1, nil},
		{"same version, written differently", "application/wallet-step+cose;v=1", errUnsupportedTyp},
		{"version 0", "application/wallet-step+cose; v=0", errUnsupportedVersion},
		{"version 2", "application/wallet-step+cose; v=2", errUnsupportedVersion},
		{"version 2, spaced differently", "application/wallet-step+cose ;  v=2", errUnsupportedVersion},
		{"version that isn't a number", "application/wallet-step+cose; v=two", errUnsupportedTyp},
		{"version too large for the client", "application/wallet-step+cose; v=256", errUnsupportedTyp},
		{"no version", "application/wallet-step+cose", errUnsupportedTyp},
		{"another parameter", "application/wallet-step+cose; v=1; x=1", errUnsupportedTyp},
		{"another media type", TypPermitV1, errUnsupportedTyp},
		{"another media type, another version", "application/wallet-session-permit+cwt; v=2", errUnsupportedTyp},
		{"typ is a number", uint64(1), errUnsupportedTyp},
		{"no typ", nil, errUnsupportedTyp},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := cose.ProtectedHeader{}
			if tc.typ != nil {
				header[typLabel] = tc.typ
			}

			err := checkTyp(header, TypStepV1)

			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// go-cose may decode a positive label as uint64, so the typ is found either
// way.
func TestCheckTypFindsAnUnsignedLabel(t *testing.T) {
	header := cose.ProtectedHeader{uint64(typLabel): TypStepV1}

	if err := checkTyp(header, TypStepV1); err != nil {
		t.Fatalf("checkTyp: %v", err)
	}
}

func TestParseSigningKeyReadsAClientKey(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	key, err := ParseSigningKey(marshal(t, signingKeyMap(&private.PublicKey)))

	if err != nil {
		t.Fatalf("ParseSigningKey: %v", err)
	}
	if key.Alg != cose.AlgorithmES384 {
		t.Fatalf("alg %v, want ES384", key.Alg)
	}
	if !key.Key.Equal(&private.PublicKey) {
		t.Fatal("parsed another key")
	}
}

func TestParseSigningKeyRejectsBadKeys(t *testing.T) {
	signing := newSigningKeyMap(t)
	p256Point := newPoint(t, ecdh.P256())
	p521Point := newPoint(t, ecdh.P521())

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"not cbor", []byte("garbage"), errBadKey},
		{"not a map", marshal(t, 42), errBadKey},
		{"a label twice", duplicateKty(t, signing), errBadKey},
		{"no kty", marshal(t, withParam(signing, keyLabelKty, nil)), errBadKey},
		{"not EC2", marshal(t, withParam(signing, keyLabelKty, int64(1))), errBadKey},
		{"carries its private part", marshal(t, withParam(signing, keyLabelD, make([]byte, 48))), errBadKey},
		{"no alg", marshal(t, withParam(signing, keyLabelAlg, nil)), errUnsupportedAlg},
		{"alg as text", marshal(t, withParam(signing, keyLabelAlg, "ES384")), errUnsupportedAlg},
		{"ES256", marshal(t, withParam(signing, keyLabelAlg, int64(cose.AlgorithmES256))), errUnsupportedAlg},
		{"a recipient alg", marshal(t, withParam(signing, keyLabelAlg, int64(algHPKE1KE))), errUnsupportedAlg},
		{"no crv", marshal(t, withParam(signing, keyLabelCrv, nil)), errBadKey},
		{"P-256", marshal(t, ec2KeyMap(cose.AlgorithmES384, coseCurveP256, p256Point)), errBadKey},
		{"P-521", marshal(t, ec2KeyMap(cose.AlgorithmES384, coseCurveP521, p521Point)), errBadKey},
		{"no x", marshal(t, withParam(signing, keyLabelX, nil)), errBadKey},
		{"compressed", marshal(t, withParam(signing, keyLabelY, true)), errBadKey},
		{"x one byte short", marshal(t, withParam(signing, keyLabelX, make([]byte, 47))), errBadKey},
		{"x one byte long", marshal(t, withParam(signing, keyLabelX, make([]byte, 49))), errBadKey},
		{"off its curve", marshal(t, withParam(signing, keyLabelX, bytes.Repeat([]byte{1}, 48))), errBadKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSigningKey(tc.data)

			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseRecipientKeyReadsAClientKey(t *testing.T) {
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	key, err := ParseRecipientKey(marshal(t, recipientKeyMap(private.PublicKey())))

	if err != nil {
		t.Fatalf("ParseRecipientKey: %v", err)
	}
	if !key.Equal(private.PublicKey()) {
		t.Fatal("parsed another key")
	}
}

func TestParseRecipientKeyRejectsBadKeys(t *testing.T) {
	recipient := newRecipientKeyMap(t)
	p256Point := newPoint(t, ecdh.P256())
	p521Point := newPoint(t, ecdh.P521())

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"not cbor", []byte("garbage"), errBadKey},
		{"carries its private part", marshal(t, withParam(recipient, keyLabelD, make([]byte, 48))), errBadKey},
		{"no alg", marshal(t, withParam(recipient, keyLabelAlg, nil)), errUnsupportedAlg},
		{"a signing alg", marshal(t, withParam(recipient, keyLabelAlg, int64(cose.AlgorithmES384))), errUnsupportedAlg},
		{"ECDH-ES + A256KW, which HPKE replaced", marshal(t, withParam(recipient, keyLabelAlg, int64(-31))), errUnsupportedAlg},
		{"ECDH-ES + A128KW", marshal(t, withParam(recipient, keyLabelAlg, int64(-29))), errUnsupportedAlg},
		{"HPKE-1-KE under the draft's unregistered id", marshal(t, withParam(recipient, keyLabelAlg, int64(47))), errUnsupportedAlg},
		{"P-256", marshal(t, ec2KeyMap(algHPKE1KE, coseCurveP256, p256Point)), errBadKey},
		{"P-521", marshal(t, ec2KeyMap(algHPKE1KE, coseCurveP521, p521Point)), errBadKey},
		{"compressed", marshal(t, withParam(recipient, keyLabelY, true)), errBadKey},
		{"off its curve", marshal(t, withParam(recipient, keyLabelX, bytes.Repeat([]byte{1}, 48))), errBadKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRecipientKey(tc.data)

			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// Every allowed alg's curve must be in the tables the parsers look it up in,
// or a key on it would reach the parser with a nil curve.
func TestAllowedAlgsHaveTheirCurves(t *testing.T) {
	for alg, curve := range signAlgs {
		if _, ok := ecdsaCurves[curve]; !ok {
			t.Errorf("%v: curve %d has no ecdsa curve", alg, curve)
		}
		if _, ok := coordinateSize(curve); !ok {
			t.Errorf("%v: curve %d has no coordinate size", alg, curve)
		}
	}
	for curve := range ecdhCurves {
		if _, ok := coordinateSize(curve); !ok {
			t.Errorf("ecdh curve %d has no coordinate size", curve)
		}
	}
}

func newSigningKeyMap(t testing.TB) map[int64]any {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return signingKeyMap(&private.PublicKey)
}

func newRecipientKeyMap(t testing.TB) map[int64]any {
	t.Helper()
	private, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return recipientKeyMap(private.PublicKey())
}

// newPoint is a real uncompressed point on curve.
func newPoint(t testing.TB, curve ecdh.Curve) []byte {
	t.Helper()
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return private.PublicKey().Bytes()
}

// duplicateKty is key with its kty written twice. A Go map can't hold that,
// so the entry is added to the encoded bytes and the map's count bumped.
func duplicateKty(t testing.TB, key map[int64]any) []byte {
	t.Helper()
	data := marshal(t, key)
	// a small map, sorted, so kty comes first: 0xa5 0x01 0x02 ...
	if data[0] < 0xa1 || data[0] > 0xb6 || data[1] != 0x01 || data[2] != 0x02 {
		t.Fatalf("not a small map starting with kty: % x", data[:3])
	}
	return append([]byte{data[0] + 1, 0x01, 0x02}, data[1:]...)
}
